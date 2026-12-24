#!/usr/bin/env python3
"""cvstore <-> security_gateway bridge (SGIP v1).

The process is started by cvstore, which passes one end of a socketpair as an
inherited file descriptor. It reads the etcd-only Vault configuration from
stdin, opens exactly one `Vault`, serves the four storage primitives over
SGIP, and exits when the parent closes the socket or sends SIGTERM.

Wire format (little endian, 15-byte header):

    magic "SGV1" (4) | kind (1) | op (1) | status (1)
    | request_id (4) | payload_len (4)

The payload layout is documented in docs/cvstore-sg-backend.md.
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import socket
import sqlite3
import struct
import sys
from enum import IntEnum

from security_gateway import __version__ as SG_VERSION
from security_gateway.vault import (
    Config,
    FieldDef,
    InvalidError,
    InvalidRecordError,
    NotFoundError,
    Record,
    Schema,
    SchemaMismatchError,
    StaleGenerationError,
    Type,
    UndecryptableError,
    Value,
    Vault,
)

SCHEMA = Schema(
    version=1,
    fields=[FieldDef(name="blob", type=Type.BYTES, encrypted=True)],
)

MAGIC = b"SGV1"
HEADER = struct.Struct("<4sBBBII")
PROTOCOL_VERSION = 1
#: cvstore always hands the socketpair over as fd 3 (see backend/sg.rs).
PROTOCOL_FD = 3
MAX_PAYLOAD = 8 * 1024 * 1024
MAX_CONTENT = 4 * 1024 * 1024
MAX_SEGMENT = 128

KIND_REQUEST = 1
KIND_RESPONSE = 2


class Op(IntEnum):
    HELLO = 1
    PUT = 2
    GET = 3
    DELETE = 4
    LIST = 5
    STATUS = 6
    SHUTDOWN = 7


class Status(IntEnum):
    OK = 0
    NOT_FOUND = 1
    INVALID = 2
    TOO_LARGE = 3
    CORRUPT = 4
    UNAVAILABLE = 5
    INTERNAL = 6
    UNSUPPORTED = 7


class ProtoError(Exception):
    """A frame or payload that does not satisfy SGIP."""


log = logging.getLogger("sgvaultd")


# -- framing ---------------------------------------------------------------


def recv_exact(sock: socket.socket, size: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def send_frame(sock, op, request_id, status, payload=b""):
    if len(payload) > MAX_PAYLOAD:
        raise ProtoError("response payload too large")
    header = HEADER.pack(
        MAGIC, KIND_RESPONSE, int(op), int(status), request_id, len(payload)
    )
    sock.sendall(header + payload)


def read_frame(sock):
    """Return ``(op, request_id, payload)`` or ``None`` on EOF."""
    raw = recv_exact(sock, HEADER.size)
    if raw is None:
        return None
    magic, kind, op, status, request_id, length = HEADER.unpack(raw)
    if magic != MAGIC or kind != KIND_REQUEST or status != 0:
        raise ProtoError("bad frame header")
    if length > MAX_PAYLOAD:
        raise ProtoError("request payload too large")
    payload = recv_exact(sock, length)
    if payload is None:
        raise ProtoError("truncated request payload")
    return op, request_id, payload


# -- payload helpers -------------------------------------------------------


class Cursor:
    def __init__(self, buf: bytes):
        self.buf = buf
        self.offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.offset + size > len(self.buf):
            raise ProtoError("truncated payload")
        out = self.buf[self.offset:self.offset + size]
        self.offset += size
        return out

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def finish(self) -> None:
        if self.offset != len(self.buf):
            raise ProtoError("trailing payload bytes")


def segment(raw: bytes) -> str:
    if not raw or len(raw) > MAX_SEGMENT:
        raise ProtoError("invalid segment length")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtoError("segment is not UTF-8") from exc
    if text in (".", "..") or "/" in text or "\x00" in text:
        raise ProtoError("invalid segment")
    return text


def parse_ns_name(cur: Cursor) -> tuple[str, str]:
    ns = segment(cur.take(cur.u16()))
    name = segment(cur.take(cur.u16()))
    return ns, name


def record_id(ns: str, name: str) -> str:
    """Build a slash-free Vault record id from an SGIP namespace and name.

    etcd-backed stores reject ``/`` in a record id because the id is one
    etcd key segment. The length prefix keeps the mapping unambiguous even
    when the namespace or name contains ``:``.
    """
    return f"{len(ns)}:{ns}{name}"


def record_prefix(ns: str) -> str:
    return f"{len(ns)}:{ns}"


def hello_payload(vault: Vault) -> bytes:
    state = vault.status()
    return json.dumps(
        {
            "protocol": PROTOCOL_VERSION,
            "security_gateway": SG_VERSION,
            "schema_version": state.schema_version,
            "schema_hash": state.schema_hash,
            "dek_version": state.dek_version,
            "crypto_mode": state.crypto_mode,
        },
        separators=(",", ":"),
    ).encode()


def status_payload(vault: Vault) -> bytes:
    state = vault.status()
    return json.dumps(
        {
            "dek_version": state.dek_version,
            "record_count": state.record_count,
            "straggler_count": state.straggler_count,
            "last_rotate_at": state.last_rotate_at,
            "crypto_mode": state.crypto_mode,
            "schema_version": state.schema_version,
            "schema_hash": state.schema_hash,
        },
        separators=(",", ":"),
    ).encode()


def _cfg_str(raw: dict, key: str, default: str = "") -> str:
    value = raw.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValueError(f"etcd.{key} must be a string")
    return value


def _cfg_float(raw: dict, key: str, default: float) -> float:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"etcd.{key} must be a number")
    return float(value)


def _cfg_str_list(raw: dict, key: str) -> list[str]:
    value = raw.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise ValueError(f"etcd.{key} must be a list of non-empty strings")
    return list(value)


def build_etcd_config(raw: object, data_dir: str) -> Config:
    """Build the etcd-only Vault configuration from the inline JSON object."""
    if not isinstance(raw, dict):
        raise ValueError("sg config must be a mapping")

    section = raw.get("etcd")
    if not isinstance(section, dict):
        raise ValueError("etcd section is required")

    endpoints = _cfg_str_list(section, "endpoints")
    if not endpoints:
        raise ValueError("etcd.endpoints must not be empty")

    node_id = _cfg_str(section, "node_id")
    if not node_id.strip():
        raise ValueError("etcd.node_id must not be empty")

    identity_cert = _cfg_str(section, "identity_cert_file")
    identity_key = _cfg_str(section, "identity_key_file")
    if not identity_cert or not identity_key:
        raise ValueError(
            "etcd.identity_cert_file and etcd.identity_key_file are required"
        )

    identity_ca = _cfg_str(section, "identity_ca_file")
    trusted = _cfg_str_list(section, "trusted_cert_sha256")
    if not identity_ca and not trusted:
        raise ValueError(
            "etcd.identity_ca_file or etcd.trusted_cert_sha256 is required"
        )
    if identity_ca and trusted:
        raise ValueError(
            "etcd.identity_ca_file and etcd.trusted_cert_sha256 are "
            "alternatives; set exactly one"
        )

    fetch_timeout = _cfg_float(section, "fetch_timeout", 30.0)
    if fetch_timeout <= 0:
        raise ValueError("etcd.fetch_timeout must be positive")
    dial_timeout = _cfg_float(section, "dial_timeout", 0.0)
    if dial_timeout < 0:
        raise ValueError("etcd.dial_timeout must not be negative")

    tls = None
    tls_raw = section.get("tls")
    if tls_raw is not None:
        if not isinstance(tls_raw, dict):
            raise ValueError("etcd.tls must be a mapping")
        ca_file = _cfg_str(tls_raw, "ca_file")
        cert_file = _cfg_str(tls_raw, "cert_file")
        key_file = _cfg_str(tls_raw, "key_file")
        if any((ca_file, cert_file, key_file)) and not all(
            (ca_file, cert_file, key_file)
        ):
            raise ValueError(
                "etcd.tls requires ca_file, cert_file and key_file together"
            )
        from security_gateway.vault.certificates import TransportTLS

        tls = TransportTLS(
            server_ca_file=ca_file,
            client_cert_file=cert_file,
            client_key_file=key_file,
        )

    from security_gateway.vault.certificates import NodeCredentials, PeerTrust
    from security_gateway.vault.cluster import EtcdConfig

    etcd = EtcdConfig(
        endpoints=tuple(endpoints),
        client="etcd3gw",
        namespace=_cfg_str(section, "namespace"),
        tls=tls,
        dial_timeout=dial_timeout,
        node_id=node_id,
        node=NodeCredentials(cert_file=identity_cert, key_file=identity_key),
        trust=PeerTrust(ca_file=identity_ca, fingerprints=tuple(trusted)),
        fetch_timeout=fetch_timeout,
    )
    return Config(data_dir=data_dir, rotation_period=0.0, etcd=etcd, multi_process=True)


# -- dispatch --------------------------------------------------------------


def dispatch(vault: Vault, op: int, payload: bytes) -> tuple[Status, bytes]:
    if op == Op.HELLO:
        return Status.OK, hello_payload(vault)

    if op == Op.STATUS:
        return Status.OK, status_payload(vault)

    if op == Op.PUT:
        cur = Cursor(payload)
        ns, name = parse_ns_name(cur)
        length = cur.u32()
        if length > MAX_CONTENT:
            return Status.TOO_LARGE, b""
        content = cur.take(length)
        cur.finish()
        record = Record(id=record_id(ns, name))
        record.set("blob", Value.new_bytes(content))
        vault.put(record)
        return Status.OK, b""

    if op == Op.GET:
        cur = Cursor(payload)
        ns, name = parse_ns_name(cur)
        cur.finish()
        try:
            content = vault.get(record_id(ns, name)).get_bytes("blob")
        except NotFoundError:
            return Status.NOT_FOUND, b""
        return Status.OK, len(content).to_bytes(4, "little") + content

    if op == Op.DELETE:
        cur = Cursor(payload)
        ns, name = parse_ns_name(cur)
        cur.finish()
        try:
            vault.delete(record_id(ns, name))
        except NotFoundError:
            return Status.NOT_FOUND, b""
        return Status.OK, b""

    if op == Op.LIST:
        cur = Cursor(payload)
        ns = segment(cur.take(cur.u16()))
        cur.finish()
        prefix = record_prefix(ns)
        names: list[bytes] = []
        total = 4
        for entry in vault.list(prefix):
            if not entry.id.startswith(prefix):
                continue
            name = entry.id[len(prefix):].encode("utf-8")
            if len(name) > 0xFFFF:
                return Status.CORRUPT, b""
            total += 2 + len(name)
            if total > MAX_PAYLOAD:
                return Status.TOO_LARGE, b""
            names.append(name)
        out = len(names).to_bytes(4, "little")
        for name in names:
            out += len(name).to_bytes(2, "little") + name
        return Status.OK, out

    if op == Op.SHUTDOWN:
        return Status.OK, b""

    return Status.UNSUPPORTED, b""


def handle(vault: Vault, op: int, payload: bytes) -> tuple[Status, bytes]:
    try:
        return dispatch(vault, op, payload)
    except NotFoundError:
        return Status.NOT_FOUND, b""
    except (
        UndecryptableError,
        StaleGenerationError,
        InvalidRecordError,
        SchemaMismatchError,
    ):
        log.exception("record exists but is not readable")
        return Status.CORRUPT, b""
    except (InvalidError, ProtoError):
        return Status.INVALID, b""
    except (OSError, sqlite3.Error):
        log.exception("storage unavailable")
        return Status.UNAVAILABLE, b""
    except Exception:  # noqa: BLE001 - the bridge must never leak a traceback
        log.exception("internal error")
        return Status.INTERNAL, b""


# -- main ------------------------------------------------------------------


class _StopRequested(Exception):
    """Raised from the signal handler to leave the blocking command loop."""


def _stop(_signum, _frame):
    raise _StopRequested


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="security_gateway bridge for cvstore")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument(
        "--config-stdin",
        action="store_true",
        help="read the inline JSON config from stdin (required)",
    )
    args = parser.parse_args(argv)
    if not args.config_stdin:
        parser.error("--config-stdin is required")

    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="sgvaultd: %(levelname)s %(message)s",
    )
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    sock = socket.socket(fileno=PROTOCOL_FD)
    vault: Vault | None = None
    try:
        try:
            vault_config = build_etcd_config(json.load(sys.stdin), args.data_dir)
            vault = Vault.open(vault_config, SCHEMA)
        except Exception as exc:  # noqa: BLE001 - reported to the parent
            log.exception("Vault.open failed")
            try:
                send_frame(
                    sock,
                    Op.HELLO,
                    0,
                    Status.INTERNAL,
                    json.dumps({"error": str(exc)}).encode(),
                )
            except OSError:
                pass
            return 1

        # Vault.open uses WAL + synchronous=NORMAL. The cvstore Backend
        # contract promises that a successful write is durable, so make every
        # commit fsync the WAL. This is fixed, not a knob.
        vault.db.execute("PRAGMA synchronous=FULL")

        send_frame(sock, Op.HELLO, 0, Status.OK, hello_payload(vault))

        while True:
            frame = read_frame(sock)
            if frame is None:
                break
            op, request_id, payload = frame
            status, body = handle(vault, op, payload)
            send_frame(sock, op, request_id, status, body)
            if op == Op.SHUTDOWN and status == Status.OK:
                break
    except _StopRequested:
        return 0
    except ProtoError:
        log.exception("protocol error")
        return 1
    finally:
        try:
            sock.close()
        except OSError:
            pass
        if vault is not None:
            try:
                vault.close()
            except Exception:  # noqa: BLE001 - shutting down anyway
                log.exception("Vault.close failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
