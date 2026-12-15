#!/usr/bin/env python3
"""CredVault node identity trust bootstrap.

Publishes this node's self-signed certificate to the etcd bootstrap board,
authenticated with the build-time sync token embedded in the ``cvstore`` binary,
and builds ``node-ca.pem`` from the records of every node listed in the
deployment ``cluster.cluster_nodes`` whitelist.

The trust anchor is intentionally narrow:

* every record carries a valid HMAC-SHA256 over
  ``credsvault-bootstrap-v1\\n<node_id>\\n<node_ip>\\n<cert_sha256>\\n<nonce>``
  keyed by the 32-byte sync token embedded in ``cvstore``;
* only records whose ``node_ip`` is an exact member of ``cluster_nodes`` are
  accepted;
* one ``node_ip`` maps to one record only;
* the bundle is written only after every whitelisted IP has a valid record,
  otherwise the script retries and finally fails closed.

The script is intentionally stdlib-only (plus the ``openssl`` CLI to parse
X.509 DER) so systemd can execute it before the AgentOS Python environment is
fully configured.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterable, Mapping, NamedTuple

try:  # pragma: no cover - Linux target
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - PyYAML is optional
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

LOG = logging.getLogger("trust-bootstrap")

PREFIX = "/credsvault/bootstrap/nodes/"
READY_PREFIX = "/credsvault/bootstrap/ready/"
SCHEMA_VERSION = 1
HMAC_DOMAIN = "credsvault-bootstrap-v1"
READY_HMAC_DOMAIN = "credsvault-bootstrap-ready-v1"
DEFAULT_RETRY_TIMEOUT = 300.0
BACKOFF_SECONDS = (2, 4, 8, 16, 30)
DEFAULT_CONFIG_PATH = "/root/.agentos/deploy/config.yaml"
DEFAULT_CVSTORE_CONFIG_PATH = "/etc/credsvault/cvstore.json"
DEFAULT_CVSTORE_BIN = "/opt/credsvault/bin/cvstore"
DEFAULT_BUNDLE_PATH = "/etc/credsvault/etcd/node-ca.pem"
META_FILENAME = "node-ca.meta.json"
_HEX_DIGITS = frozenset("0123456789abcdef")
_PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
_PEM_END = "-----END CERTIFICATE-----"


class BootstrapError(Exception):
    """Base error for trust bootstrap failures."""


class ConfigError(BootstrapError):
    """A local input (sync token, config, certificate, local IP) is invalid."""


class RecordError(BootstrapError):
    """A single bootstrap board record is invalid and must be rejected."""


class EtcdError(BootstrapError):
    """An etcd request failed and can be retried."""


class IncompleteBundleError(BootstrapError):
    """The whitelist is not yet fully covered by valid records."""

    def __init__(
        self,
        missing: list[str],
        *,
        duplicate_ips: list[str] | None = None,
    ) -> None:
        self.missing = list(missing)
        self.duplicate_ips = list(duplicate_ips or [])
        detail = "missing=" + ",".join(self.missing)
        if self.duplicate_ips:
            detail += " duplicate_node_ip=" + ",".join(self.duplicate_ips)
        super().__init__(detail)


# ---------------------------------------------------------------------------
# Encoding / generic helpers
# ---------------------------------------------------------------------------


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def _prefix_end(prefix: bytes) -> bytes:
    """Exclusive upper bound for an etcd range query over ``prefix``."""
    buf = bytearray(prefix)
    for index in range(len(buf) - 1, -1, -1):
        if buf[index] != 0xFF:
            buf[index] += 1
            return bytes(buf[: index + 1])
    return b"\x00"


def _pem_from_der(der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index : index + 64] for index in range(0, len(body), 64)]
    return (f"{_PEM_BEGIN}\n" + "\n".join(lines) + f"\n{_PEM_END}\n").encode("ascii")


def _der_from_pem(pem: bytes) -> bytes:
    text = pem.decode("ascii", errors="strict")
    start = text.find(_PEM_BEGIN)
    stop = text.find(_PEM_END, start + len(_PEM_BEGIN)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise ValueError("no PEM certificate block found")
    body = "".join(text[start + len(_PEM_BEGIN) : stop].split())
    if not body:
        raise ValueError("empty PEM certificate block")
    return base64.b64decode(body.encode("ascii"), validate=True)


def _meta_path(bundle_path: str) -> str:
    return os.path.join(os.path.dirname(bundle_path) or ".", META_FILENAME)


def _encode_record(record: Mapping[str, Any]) -> bytes:
    return json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _is_hex64(value: str) -> bool:
    return len(value) == 64 and all(c in _HEX_DIGITS for c in value)


def _parse_ipv4(value: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def _require_mapping(value: Any, message: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(message)
    return value


def _require_str(record: Mapping[str, Any], name: str) -> str:
    value = record.get(name)
    if not isinstance(value, str) or not value:
        raise RecordError(f"field {name!r} must be a non-empty string")
    return value


def _require_hex64(record: Mapping[str, Any], name: str, *, prefix: str = "") -> str:
    value = _require_str(record, name).lower()
    if not _is_hex64(value):
        raise RecordError(f"{prefix}{name} must be 64 lowercase hex characters")
    return value


def _require_schema_version(record: Mapping[str, Any], *, prefix: str = "") -> None:
    version = record.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA_VERSION:
        raise RecordError(f"unsupported {prefix}schema_version: {version!r}")


def _parse_record_json(raw: bytes, *, prefix: str = "") -> dict[str, Any]:
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RecordError(f"{prefix}record is not valid JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise RecordError(f"{prefix}record must be a JSON object")
    return record


# ---------------------------------------------------------------------------
# Sync token / deployment inputs
# ---------------------------------------------------------------------------


def parse_sync_token(text: str) -> bytes:
    """Parse ``cvstore sync-token`` stdout (64 hex chars) as 32 bytes."""
    token_hex = text.strip()
    if len(token_hex) != 64:
        raise ConfigError("sync token must be 64 hex characters (32 bytes)")
    try:
        token = bytes.fromhex(token_hex)
    except ValueError as exc:
        raise ConfigError(f"sync token is not valid hex: {exc}") from exc
    if len(token) != 32:
        raise ConfigError("sync token must decode to 32 bytes")
    return token


def read_sync_token(cvstore_bin: str) -> bytes:
    """Ask the cvstore binary for its embedded build-time sync token."""
    try:
        proc = subprocess.run(
            [cvstore_bin, "sync-token"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
    except OSError as exc:
        raise ConfigError(f"cannot execute cvstore binary {cvstore_bin}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ConfigError(f"cvstore sync-token timed out: {cvstore_bin}") from exc
    if proc.returncode != 0:
        raise ConfigError(f"cvstore sync-token failed (rc={proc.returncode})")
    return parse_sync_token(proc.stdout or "")


def _parse_cluster_nodes_fallback(text: str) -> Any:
    """Best-effort parser for the block-style ``cluster.cluster_nodes`` list."""
    key_indent: int | None = None
    in_nodes = False
    values: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_nodes:
            if not (stripped.startswith("- ") and key_indent is not None and indent > key_indent):
                break
            value = stripped[2:].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values.append(value)
            continue
        if not stripped.startswith("cluster_nodes:"):
            continue
        remainder = stripped[len("cluster_nodes:") :].strip()
        key_indent = indent
        if remainder:
            if remainder.startswith("[") and remainder.endswith("]"):
                try:
                    return json.loads(remainder)
                except ValueError:
                    return None
            return None
        in_nodes = True
    return values or None


def parse_cluster_nodes(path: str) -> list[str]:
    """Load ``cluster.cluster_nodes`` as a non-empty list of concrete IPv4s."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise ConfigError(f"cannot read deployment config {path}: {exc}") from exc

    nodes: Any = None
    if yaml is not None:
        try:
            data = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - malformed YAML is a config error
            raise ConfigError(f"cannot parse deployment config {path}: {exc}") from exc
        if isinstance(data, Mapping):
            cluster = data.get("cluster")
            if isinstance(cluster, Mapping):
                nodes = cluster.get("cluster_nodes")
    if nodes is None:
        nodes = _parse_cluster_nodes_fallback(text)

    if not isinstance(nodes, (list, tuple)):
        raise ConfigError(f"cluster.cluster_nodes is missing or not a list in {path}")
    if not nodes:
        raise ConfigError(f"cluster.cluster_nodes must not be empty in {path}")

    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in nodes:
        if not isinstance(raw, str):
            raise ConfigError(f"cluster.cluster_nodes entries must be IPv4 strings, got {raw!r}")
        value = raw.strip()
        addr = _parse_ipv4(value)
        if addr is None:
            raise ConfigError(f"cluster.cluster_nodes entry is not an IPv4 address: {value!r}")
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
            raise ConfigError(f"cluster.cluster_nodes entry must be a concrete node address: {value}")
        canonical = str(addr)
        if canonical in seen:
            raise ConfigError(f"cluster.cluster_nodes contains a duplicate address: {canonical}")
        seen.add(canonical)
        cleaned.append(canonical)
    return cleaned


def load_cvstore_config(path: str) -> dict[str, Any]:
    """Extract the etcd endpoints/node_id/identity cert path from cvstore.json."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError as exc:
        raise ConfigError(f"cannot read cvstore config {path}: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"cvstore config {path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"cvstore config {path} must be a JSON object")
    backend_config = _require_mapping(
        raw.get("backend_config"), f"cvstore config {path} has no backend_config object"
    )
    vault_config = _require_mapping(
        backend_config.get("vault_config"),
        f"cvstore config {path} has no vault_config object",
    )
    etcd = _require_mapping(
        vault_config.get("etcd"), f"cvstore config {path} has no vault_config.etcd object"
    )

    endpoints_raw = etcd.get("endpoints")
    if not isinstance(endpoints_raw, list):
        raise ConfigError(f"cvstore config {path} etcd.endpoints must be a list")
    endpoints: list[str] = []
    for item in endpoints_raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(
                f"cvstore config {path} etcd.endpoints entries must be non-empty strings"
            )
        endpoints.append(item.strip().rstrip("/"))
    if not endpoints:
        raise ConfigError(f"cvstore config {path} etcd.endpoints must not be empty")

    node_id = etcd.get("node_id")
    if not isinstance(node_id, str) or not node_id.strip():
        raise ConfigError(f"cvstore config {path} etcd.node_id is required")
    node_id = node_id.strip()
    if "/" in node_id:
        raise ConfigError(f"cvstore config {path} etcd.node_id must not contain '/'")

    cert_path = etcd.get("identity_cert_file")
    if not isinstance(cert_path, str) or not cert_path.strip():
        raise ConfigError(f"cvstore config {path} etcd.identity_cert_file is required")
    return {
        "endpoints": endpoints,
        "node_id": node_id,
        "identity_cert_file": cert_path.strip(),
    }


# ---------------------------------------------------------------------------
# Certificates and HMAC
# ---------------------------------------------------------------------------


def _openssl_path() -> str:
    for candidate in (shutil.which("openssl"), "/usr/bin/openssl", "/bin/openssl"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise ConfigError("openssl is required to parse node certificates")


def validate_certificate_der(der: bytes, *, openssl: str | None = None) -> None:
    """Parse a DER certificate with openssl; raise ValueError when invalid."""
    if not der:
        raise ValueError("empty certificate DER")
    try:
        proc = subprocess.run(
            [openssl or _openssl_path(), "x509", "-inform", "DER", "-noout"],
            input=der,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"cannot run openssl: {exc}") from exc
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"certificate cannot be parsed: {message or 'openssl failed'}")


def load_local_certificate(
    path: str, *, openssl: str | None = None
) -> tuple[bytes, str, bytes]:
    """Read the local PEM cert and return (der, sha256 hex, canonical PEM)."""
    try:
        with open(path, "rb") as fh:
            pem = fh.read()
    except OSError as exc:
        raise ConfigError(f"cannot read local node certificate {path}: {exc}") from exc
    try:
        der = _der_from_pem(pem)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ConfigError(
            f"local node certificate {path} is not a valid PEM certificate: {exc}"
        ) from exc
    try:
        validate_certificate_der(der, openssl=openssl)
    except ValueError as exc:
        raise ConfigError(f"local node certificate {path} is invalid: {exc}") from exc
    return der, hashlib.sha256(der).hexdigest(), _pem_from_der(der)


def hmac_message(node_id: str, node_ip: str, cert_sha256: str, nonce: str) -> bytes:
    return (
        f"{HMAC_DOMAIN}\n{node_id}\n{node_ip}\n{cert_sha256}\n{nonce}"
    ).encode("utf-8")


def _hmac_hex(token: bytes, message: bytes) -> str:
    return hmac.new(token, message, hashlib.sha256).hexdigest()


def compute_hmac(token: bytes, node_id: str, node_ip: str, cert_sha256: str, nonce: str) -> str:
    return _hmac_hex(token, hmac_message(node_id, node_ip, cert_sha256, nonce))


def make_record(
    *,
    token: bytes,
    node_id: str,
    node_ip: str,
    cert_der: bytes,
    nonce: str | None = None,
    updated_at: int | None = None,
) -> dict[str, Any]:
    cert_sha256 = hashlib.sha256(cert_der).hexdigest()
    nonce = nonce or secrets.token_hex(16)
    updated_at = int(time.time()) if updated_at is None else int(updated_at)
    return {
        "schema_version": SCHEMA_VERSION,
        "node_id": node_id,
        "node_ip": node_ip,
        "cert_der_b64": _b64e(cert_der),
        "cert_sha256": cert_sha256,
        "nonce": nonce,
        "updated_at": updated_at,
        "hmac": compute_hmac(token, node_id, node_ip, cert_sha256, nonce),
    }


def verify_record(
    key: str,
    raw: bytes,
    *,
    token: bytes,
    cluster_nodes: Iterable[str],
    openssl: str | None = None,
) -> dict[str, Any]:
    """Validate one bootstrap record; raise RecordError when it must be rejected."""
    if not key.startswith(PREFIX):
        raise RecordError(f"unexpected keyspace: {key!r}")
    key_node_id = key[len(PREFIX) :]
    if not key_node_id or "/" in key_node_id:
        raise RecordError(f"invalid node key: {key!r}")

    record = _parse_record_json(raw)
    _require_schema_version(record)

    node_id = _require_str(record, "node_id")
    if node_id != key_node_id:
        raise RecordError(
            f"record node_id {node_id!r} does not match key suffix {key_node_id!r}"
        )
    node_ip = _require_str(record, "node_ip")
    addr = _parse_ipv4(node_ip)
    if addr is None:
        raise RecordError(f"node_ip is not an IPv4 address: {node_ip!r}")
    if str(addr) != node_ip:
        raise RecordError(f"node_ip is not canonical: {node_ip!r}")
    if node_ip not in set(cluster_nodes):
        raise RecordError(f"node_ip {node_ip} is not in cluster_nodes")

    cert_der_b64 = _require_str(record, "cert_der_b64")
    try:
        cert_der = _b64d(cert_der_b64)
    except Exception as exc:  # noqa: BLE001 - any decode failure rejects the record
        raise RecordError(f"cert_der_b64 is not valid base64: {exc}") from exc
    if not cert_der:
        raise RecordError("cert_der_b64 decodes to empty data")

    cert_sha256 = _require_hex64(record, "cert_sha256")
    if not hmac.compare_digest(hashlib.sha256(cert_der).hexdigest(), cert_sha256):
        raise RecordError("cert_sha256 does not match cert_der_b64")
    try:
        validate_certificate_der(cert_der, openssl=openssl)
    except ValueError as exc:
        raise RecordError(str(exc)) from exc

    nonce = _require_str(record, "nonce")
    updated_at = record.get("updated_at")
    if isinstance(updated_at, bool) or not isinstance(updated_at, int):
        raise RecordError("updated_at must be an integer")
    signature = _require_hex64(record, "hmac")
    expected = compute_hmac(token, node_id, node_ip, cert_sha256, nonce)
    if not hmac.compare_digest(expected, signature):
        raise RecordError("HMAC verification failed")
    return {
        "node_id": node_id,
        "node_ip": node_ip,
        "cert_der": cert_der,
        "cert_sha256": cert_sha256,
        "cert_pem": _pem_from_der(cert_der),
        "nonce": nonce,
        "updated_at": updated_at,
    }


# ---------------------------------------------------------------------------
# Bundle / metadata
# ---------------------------------------------------------------------------


def build_bundle(
    records: Iterable[dict[str, Any]],
    cluster_nodes: Iterable[str],
    *,
    token: bytes,
) -> tuple[bytes, dict[str, Any]]:
    """Build the ordered PEM bundle and metadata from verified records."""
    whitelist = list(cluster_nodes)
    by_ip: dict[str, dict[str, Any]] = {}
    duplicate_ips: set[str] = set()
    for record in records:
        node_ip = record["node_ip"]
        if node_ip in by_ip:
            duplicate_ips.add(node_ip)
        else:
            by_ip[node_ip] = record
    for node_ip in duplicate_ips:
        by_ip.pop(node_ip, None)
    missing = [node_ip for node_ip in whitelist if node_ip not in by_ip]
    if missing or duplicate_ips:
        raise IncompleteBundleError(missing, duplicate_ips=sorted(duplicate_ips))
    ordered = [by_ip[node_ip] for node_ip in sorted(by_ip)]
    bundle = b"".join(record["cert_pem"] for record in ordered)
    if not bundle:
        raise IncompleteBundleError(whitelist)
    meta = {
        "schema_version": 1,
        "nodes": [
            {
                "node_id": record["node_id"],
                "node_ip": record["node_ip"],
                "cert_sha256": record["cert_sha256"],
            }
            for record in ordered
        ],
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "sync_token_sha256": hashlib.sha256(token).hexdigest(),
        "updated_at": int(time.time()),
    }
    return bundle, meta


def _parse_pem_bundle(bundle: bytes) -> list[bytes]:
    """Decode every certificate block in a PEM bundle, rejecting extra data."""
    try:
        text = bundle.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"bundle is not ASCII PEM: {exc}") from exc
    certs: list[bytes] = []
    pos = 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return certs
        if not text.startswith(_PEM_BEGIN, pos):
            raise ValueError("unexpected data in certificate bundle")
        stop = text.find(_PEM_END, pos + len(_PEM_BEGIN))
        if stop < 0:
            raise ValueError("unterminated certificate block")
        block = text[pos : stop + len(_PEM_END)]
        certs.append(_der_from_pem(block.encode("ascii")))
        pos = stop + len(_PEM_END)


def _load_meta_and_bundle(bundle_path: str) -> tuple[dict[str, Any], bytes] | None:
    try:
        with open(_meta_path(bundle_path), "r", encoding="utf-8") as fh:
            meta = json.load(fh)
        with open(bundle_path, "rb") as fh:
            bundle = fh.read()
    except (OSError, ValueError):
        return None
    if not isinstance(meta, dict):
        return None
    try:
        _require_schema_version(meta)
    except RecordError:
        return None
    return meta, bundle


def _meta_entries(
    meta: Mapping[str, Any], whitelist: list[str]
) -> list[dict[str, str]] | None:
    nodes = meta.get("nodes")
    if not isinstance(nodes, list) or len(nodes) != len(whitelist):
        return None
    entries: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    seen_ids: set[str] = set()
    for item in nodes:
        if not isinstance(item, dict):
            return None
        node_id = item.get("node_id")
        node_ip = item.get("node_ip")
        cert_sha256 = item.get("cert_sha256")
        if (
            not isinstance(node_id, str)
            or not node_id
            or "/" in node_id
            or not isinstance(node_ip, str)
            or node_ip not in whitelist
            or not isinstance(cert_sha256, str)
            or not _is_hex64(cert_sha256.lower())
        ):
            return None
        cert_sha256 = cert_sha256.lower()
        if node_ip in seen_ips or node_id in seen_ids:
            return None
        seen_ips.add(node_ip)
        seen_ids.add(node_id)
        entries.append({"node_id": node_id, "node_ip": node_ip, "cert_sha256": cert_sha256})
    if sorted(seen_ips) != whitelist:
        return None
    return entries


def _local_entry_matches(
    entries: Iterable[Mapping[str, str]], node_id: str, node_ip: str, cert_der: bytes
) -> bool:
    local_sha256 = hashlib.sha256(cert_der).hexdigest()
    matches = [entry for entry in entries if entry["node_ip"] == node_ip]
    return (
        len(matches) == 1
        and matches[0]["node_id"] == node_id
        and matches[0]["cert_sha256"] == local_sha256
    )


def _bundle_matches_meta(
    bundle: bytes,
    entries: Iterable[Mapping[str, str]],
    meta: Mapping[str, Any],
) -> bool:
    bundle_sha256 = meta.get("bundle_sha256")
    if not isinstance(bundle_sha256, str) or len(bundle_sha256) != 64:
        return False
    if bundle_sha256.lower() != hashlib.sha256(bundle).hexdigest():
        return False
    try:
        certs = _parse_pem_bundle(bundle)
    except ValueError:
        return False
    ordered = sorted(entries, key=lambda entry: entry["node_ip"])
    actual = [hashlib.sha256(cert).hexdigest() for cert in certs]
    return actual == [entry["cert_sha256"] for entry in ordered]


def load_reusable_bundle(
    bundle_path: str,
    *,
    cluster_nodes: Iterable[str],
    node_id: str,
    node_ip: str,
    cert_der: bytes,
    token_sha256: str,
) -> dict[str, Any] | None:
    """Return existing metadata when the local bundle is complete and current."""
    loaded = _load_meta_and_bundle(bundle_path)
    if loaded is None:
        return None
    meta, bundle = loaded
    token_sha = meta.get("sync_token_sha256")
    if (
        not isinstance(token_sha, str)
        or len(token_sha) != 64
        or token_sha.lower() != token_sha256.lower()
    ):
        return None
    whitelist = sorted(cluster_nodes)
    entries = _meta_entries(meta, whitelist)
    if entries is None:
        return None
    if not _local_entry_matches(entries, node_id, node_ip, cert_der):
        return None
    if not _bundle_matches_meta(bundle, entries, meta):
        return None
    return meta


# ---------------------------------------------------------------------------
# Ready records / atomic files
# ---------------------------------------------------------------------------


def compute_ready_hmac(token: bytes, node_id: str, node_ip: str, bundle_sha256: str) -> str:
    message = f"{READY_HMAC_DOMAIN}\n{node_id}\n{node_ip}\n{bundle_sha256}"
    return _hmac_hex(token, message.encode("utf-8"))


def make_ready_record(
    *, token: bytes, node_id: str, node_ip: str, bundle_sha256: str
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "node_id": node_id,
        "node_ip": node_ip,
        "bundle_sha256": bundle_sha256,
        "hmac": compute_ready_hmac(token, node_id, node_ip, bundle_sha256),
    }


def verify_ready_record(
    key: str,
    raw: bytes,
    *,
    token: bytes,
    cluster_nodes: Iterable[str],
) -> dict[str, Any]:
    """Validate one bootstrap readiness record."""
    if not key.startswith(READY_PREFIX):
        raise RecordError(f"unexpected ready keyspace: {key!r}")
    key_ip = key[len(READY_PREFIX) :]
    if not key_ip or "/" in key_ip:
        raise RecordError(f"invalid ready key: {key!r}")
    record = _parse_record_json(raw, prefix="ready ")
    _require_schema_version(record, prefix="ready ")
    node_id = _require_str(record, "node_id")
    node_ip = _require_str(record, "node_ip")
    addr = _parse_ipv4(node_ip)
    if addr is None:
        raise RecordError(f"ready node_ip is not an IPv4 address: {node_ip!r}")
    if str(addr) != node_ip or node_ip != key_ip:
        raise RecordError("ready node_ip does not match key suffix")
    if node_ip not in set(cluster_nodes):
        raise RecordError(f"ready node_ip {node_ip} is not in cluster_nodes")
    bundle_sha256 = _require_hex64(record, "bundle_sha256", prefix="ready ")
    signature = _require_hex64(record, "hmac", prefix="ready ")
    expected = compute_ready_hmac(token, node_id, node_ip, bundle_sha256)
    if not hmac.compare_digest(expected, signature):
        raise RecordError("ready HMAC verification failed")
    return {"node_id": node_id, "node_ip": node_ip, "bundle_sha256": bundle_sha256}


def _atomic_write(path: str, data: bytes, mode: int = 0o644) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".trust-bootstrap-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_bundle(bundle_path: str, bundle: bytes, meta: Mapping[str, Any]) -> None:
    try:
        _atomic_write(bundle_path, bundle, 0o644)
        _atomic_write(
            _meta_path(bundle_path),
            (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            0o644,
        )
    except OSError as exc:
        raise BootstrapError(f"failed to write trust bundle {bundle_path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Local IP detection
# ---------------------------------------------------------------------------


def detect_local_ipv4s() -> set[str]:
    """Return all IPv4 addresses assigned to local interfaces."""
    if fcntl is None:  # pragma: no cover - Linux target
        return set()
    import socket
    import struct

    result: set[str] = set()
    for _, name in socket.if_nameindex():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                packed = struct.pack("256s", name[:15].encode("utf-8"))
                addr = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
            result.add(socket.inet_ntoa(addr[20:24]))
        except OSError:
            continue
    return result


def select_local_ip(
    cluster_nodes: list[str],
    local_ips: Iterable[str],
    explicit: str | None = None,
) -> str:
    local = set(local_ips)
    if explicit:
        addr = _parse_ipv4(explicit.strip())
        if addr is None:
            raise ConfigError(f"--local-ip is not an IPv4 address: {explicit!r}")
        value = str(addr)
        if value not in cluster_nodes:
            raise ConfigError(f"local IP {value} is not in cluster.cluster_nodes")
        if local and value not in local:
            raise ConfigError(f"local IP {value} is not assigned to this host")
        return value
    candidates = [ip for ip in cluster_nodes if ip in local]
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise ConfigError(
            "no local IPv4 address matches cluster.cluster_nodes "
            f"(cluster_nodes={','.join(cluster_nodes)} local={','.join(sorted(local))})"
        )
    bind_ip = os.environ.get("BIND_IP", "").strip()
    if bind_ip in candidates:
        return bind_ip
    raise ConfigError(
        "multiple local IPv4 addresses match cluster.cluster_nodes "
        f"({','.join(candidates)}); set BIND_IP or --local-ip"
    )


# ---------------------------------------------------------------------------
# etcd HTTP/JSON client
# ---------------------------------------------------------------------------


class EtcdClient:
    """Minimal etcd v3 HTTP/JSON gateway client."""

    def __init__(self, endpoints: Iterable[str], timeout: float = 5.0) -> None:
        self.endpoints = [endpoint.rstrip("/") for endpoint in endpoints]
        self.timeout = timeout

    def _request(self, path: str, body: Mapping[str, Any]) -> dict[str, Any]:
        payload = json.dumps(body).encode("utf-8")
        last_error: Exception | None = None
        for endpoint in self.endpoints:
            request = urllib.request.Request(
                endpoint + path,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
                data = json.loads(raw.decode("utf-8")) if raw else {}
                if isinstance(data, dict) and data.get("error"):
                    raise EtcdError(f"etcd error: {data.get('error')}")
                if not isinstance(data, dict):
                    raise EtcdError("unexpected etcd response type")
                return data
            except EtcdError:
                raise
            except (OSError, ValueError, urllib.error.URLError) as exc:
                last_error = exc
        raise EtcdError(f"etcd request {path} failed: {last_error}")

    def put(self, key: str, value: bytes) -> None:
        self._request(
            "/v3/kv/put", {"key": _b64e(key.encode("utf-8")), "value": _b64e(value)}
        )

    def _range_request(self, path: str, prefix: str) -> dict[str, Any]:
        prefix_bytes = prefix.encode("utf-8")
        return self._request(
            path,
            {
                "key": _b64e(prefix_bytes),
                "range_end": _b64e(_prefix_end(prefix_bytes)),
            },
        )

    def delete_prefix(self, prefix: str) -> None:
        self._range_request("/v3/kv/deleterange", prefix)

    def range_prefix(self, prefix: str) -> list[tuple[str, bytes]]:
        response = self._range_request("/v3/kv/range", prefix)
        entries: list[tuple[str, bytes]] = []
        for item in response.get("kvs") or []:
            if not isinstance(item, dict) or not isinstance(item.get("key"), str):
                continue
            try:
                key = _b64d(item["key"]).decode("utf-8")
                raw_value = item.get("value", "")
                value = _b64d(raw_value) if isinstance(raw_value, str) and raw_value else b""
            except Exception as exc:  # noqa: BLE001 - malformed etcd payload is an error
                raise EtcdError(f"malformed etcd record: {exc}") from exc
            entries.append((key, value))
        return entries


# ---------------------------------------------------------------------------
# Main bootstrap loop
# ---------------------------------------------------------------------------


def _mark_ready_and_cleanup(
    *,
    client: Any,
    token: bytes,
    node_id: str,
    node_ip: str,
    cluster_nodes: list[str],
    bundle_sha256: str,
) -> None:
    """Mark this node ready; remove bootstrap keys once every node is ready.

    Cleanup is best-effort: the local bundle is already durable, so a transient
    etcd failure must not prevent cvstore from starting. Ready markers are
    deleted before node records so a stale marker cannot cause a later run to
    delete node records prematurely.
    """
    record = make_ready_record(
        token=token, node_id=node_id, node_ip=node_ip, bundle_sha256=bundle_sha256
    )
    try:
        client.put(READY_PREFIX + node_ip, _encode_record(record))
        ready_ips: set[str] = set()
        entries = client.range_prefix(READY_PREFIX)
        for entry_key, entry_value in entries:
            try:
                ready = verify_ready_record(
                    entry_key, entry_value, token=token, cluster_nodes=cluster_nodes
                )
            except RecordError as exc:
                LOG.warning("ignoring bootstrap ready record %s: %s", entry_key, exc)
                continue
            if ready["bundle_sha256"] != bundle_sha256:
                LOG.warning(
                    "ignoring bootstrap ready record %s with stale bundle digest", entry_key
                )
                continue
            ready_ips.add(ready["node_ip"])
        missing = [ip for ip in cluster_nodes if ip not in ready_ips]
        if missing:
            LOG.info(
                "waiting for peers to confirm identity bundle before etcd cleanup: %s",
                ",".join(missing),
            )
            return
        client.delete_prefix(READY_PREFIX)
        client.delete_prefix(PREFIX)
        LOG.info(
            "all cluster nodes confirmed identity bundle; removed bootstrap "
            "node/ready records from etcd"
        )
    except EtcdError as exc:
        LOG.warning("failed to record bootstrap readiness or clean etcd records: %s", exc)


class _BootstrapContext(NamedTuple):
    cluster_nodes: list[str]
    endpoints: list[str]
    node_id: str
    node_ip: str
    cert_der: bytes
    token: bytes


def _load_bootstrap_context(
    *,
    deploy_config: str,
    cvstore_config: str,
    cvstore_bin: str,
    local_ip: str | None,
    local_ips_fn: Callable[[], Iterable[str]],
    openssl: str | None,
) -> _BootstrapContext:
    cluster_nodes = parse_cluster_nodes(deploy_config)
    cvstore = load_cvstore_config(cvstore_config)
    node_id = cvstore["node_id"]
    cert_der, _cert_sha256, _cert_pem = load_local_certificate(
        cvstore["identity_cert_file"], openssl=openssl
    )
    local_ips = local_ips_fn()
    node_ip = select_local_ip(cluster_nodes, local_ips, local_ip)
    token = read_sync_token(cvstore_bin)
    return _BootstrapContext(
        cluster_nodes=cluster_nodes,
        endpoints=cvstore["endpoints"],
        node_id=node_id,
        node_ip=node_ip,
        cert_der=cert_der,
        token=token,
    )


def _publish_record(client: Any, key: str, ctx: _BootstrapContext) -> None:
    record = make_record(
        token=ctx.token, node_id=ctx.node_id, node_ip=ctx.node_ip, cert_der=ctx.cert_der
    )
    client.put(key, _encode_record(record))
    LOG.info("published bootstrap record node_id=%s node_ip=%s", ctx.node_id, ctx.node_ip)


def _verified_records(
    entries: Iterable[tuple[str, bytes]], ctx: _BootstrapContext, openssl: str | None
) -> tuple[list[dict[str, Any]], bool]:
    verified: list[dict[str, Any]] = []
    own_valid = False
    for entry_key, entry_value in entries:
        try:
            record = verify_record(
                entry_key,
                entry_value,
                token=ctx.token,
                cluster_nodes=ctx.cluster_nodes,
                openssl=openssl,
            )
        except RecordError as exc:
            LOG.warning("ignoring bootstrap record %s: %s", entry_key, exc)
            continue
        verified.append(record)
        if record["node_id"] == ctx.node_id and record["node_ip"] == ctx.node_ip:
            own_valid = True
    return verified, own_valid


def run_bootstrap(
    *,
    deploy_config: str,
    cvstore_config: str,
    cvstore_bin: str,
    bundle_path: str,
    retry_timeout: float = DEFAULT_RETRY_TIMEOUT,
    local_ip: str | None = None,
    force: bool = False,
    etcd_factory: Callable[[list[str]], Any] = EtcdClient,
    local_ips_fn: Callable[[], Iterable[str]] = detect_local_ipv4s,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    openssl: str | None = None,
) -> dict[str, Any]:
    """Publish this node's record and materialize the whitelisted bundle.

    Local configuration/identity problems raise ConfigError immediately
    (fail-closed, no retry). Missing peers / transient etcd failures are
    retried with backoff until ``retry_timeout`` elapses.
    """
    if retry_timeout < 0:
        raise ConfigError("retry timeout must not be negative")
    ctx = _load_bootstrap_context(
        deploy_config=deploy_config,
        cvstore_config=cvstore_config,
        cvstore_bin=cvstore_bin,
        local_ip=local_ip,
        local_ips_fn=local_ips_fn,
        openssl=openssl,
    )
    if not force:
        reusable = load_reusable_bundle(
            bundle_path,
            cluster_nodes=ctx.cluster_nodes,
            node_id=ctx.node_id,
            node_ip=ctx.node_ip,
            cert_der=ctx.cert_der,
            token_sha256=hashlib.sha256(ctx.token).hexdigest(),
        )
        if reusable is not None:
            LOG.info(
                "existing node identity bundle is complete; skipping sync "
                "(sha256=%s, path=%s)",
                reusable.get("bundle_sha256"),
                bundle_path,
            )
            return reusable

    client = etcd_factory(ctx.endpoints)
    key = PREFIX + ctx.node_id
    deadline = monotonic_fn() + retry_timeout
    published = False
    attempt = 0
    last_detail = "no attempts made"
    while True:
        try:
            if not published:
                _publish_record(client, key, ctx)
                published = True
            verified, own_valid = _verified_records(
                client.range_prefix(PREFIX), ctx, openssl
            )
            if not own_valid:
                LOG.warning(
                    "own bootstrap record node_id=%s node_ip=%s is missing or invalid; republishing",
                    ctx.node_id,
                    ctx.node_ip,
                )
                published = False
                raise IncompleteBundleError([ctx.node_ip])
            bundle, meta = build_bundle(verified, ctx.cluster_nodes, token=ctx.token)
            write_bundle(bundle_path, bundle, meta)
            LOG.info(
                "node identity bundle ready: %d nodes, sha256=%s, path=%s",
                len(meta["nodes"]),
                meta["bundle_sha256"],
                bundle_path,
            )
            _mark_ready_and_cleanup(
                client=client,
                token=ctx.token,
                node_id=ctx.node_id,
                node_ip=ctx.node_ip,
                cluster_nodes=ctx.cluster_nodes,
                bundle_sha256=meta["bundle_sha256"],
            )
            return meta
        except IncompleteBundleError as exc:
            last_detail = str(exc)
            LOG.info("waiting for cluster nodes: %s", last_detail)
        except EtcdError as exc:
            last_detail = str(exc)
            LOG.warning("etcd unavailable during bootstrap: %s", exc)

        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            raise BootstrapError(
                f"trust bootstrap timed out after {retry_timeout:g}s: {last_detail}"
            )
        delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
        attempt += 1
        sleep_fn(min(float(delay), remaining))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Publish local CredVault node cert and build node-ca.pem bundle"
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--cvstore-config", default=DEFAULT_CVSTORE_CONFIG_PATH)
    parser.add_argument("--cvstore-bin", default=DEFAULT_CVSTORE_BIN)
    parser.add_argument("--bundle", default=DEFAULT_BUNDLE_PATH)
    parser.add_argument("--retry-timeout", type=float, default=DEFAULT_RETRY_TIMEOUT)
    parser.add_argument("--local-ip", default=None)
    parser.add_argument(
        "--force",
        action="store_true",
        help="always resynchronize from etcd even if the local bundle is complete",
    )
    parser.add_argument(
        "--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR")
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, args.log_level),
        format="trust-bootstrap: %(levelname)s %(message)s",
    )
    try:
        run_bootstrap(
            deploy_config=args.config,
            cvstore_config=args.cvstore_config,
            cvstore_bin=args.cvstore_bin,
            bundle_path=args.bundle,
            retry_timeout=args.retry_timeout,
            local_ip=args.local_ip,
            force=args.force,
        )
    except BootstrapError as exc:
        LOG.error("trust bootstrap failed: %s", exc)
        return 1
    except Exception as exc:  # noqa: BLE001 - never leak secrets, report and fail closed
        LOG.error("trust bootstrap failed unexpectedly: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
