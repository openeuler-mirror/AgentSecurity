#!/usr/bin/env python3
"""End-to-end test for sgvaultd.py without Rust.

    /opt/cvstore/venv/bin/python test_sgvaultd.py

It starts the bridge on one end of a socketpair and exercises the four SGIP
storage primitives plus SHUTDOWN. The interpreter running the test must have
`security_gateway` installed; the child inherits the same interpreter.
"""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "sgvaultd.py")

MAGIC = b"SGV1"
HEADER = struct.Struct("<4sBBBII")

OP_HELLO = 1
OP_PUT = 2
OP_GET = 3
OP_DELETE = 4
OP_LIST = 5
OP_STATUS = 6
OP_SHUTDOWN = 7

STATUS_OK = 0
STATUS_NOT_FOUND = 1


def recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("bridge closed the connection")
        buf += chunk
    return bytes(buf)


def send(sock: socket.socket, op: int, payload: bytes = b"", request_id: int = 1) -> None:
    sock.sendall(
        HEADER.pack(MAGIC, 1, op, 0, request_id, len(payload)) + payload
    )


def recv(sock: socket.socket) -> tuple[int, int, int, bytes]:
    magic, kind, op, status, request_id, length = HEADER.unpack(
        recv_exact(sock, HEADER.size)
    )
    if magic != MAGIC or kind != 2:
        raise AssertionError(f"bad response header: {magic!r} kind={kind}")
    payload = recv_exact(sock, length)
    return op, status, request_id, payload


def put_payload(ns: str, name: str, content: bytes) -> bytes:
    return (
        len(ns).to_bytes(2, "little")
        + ns.encode()
        + len(name).to_bytes(2, "little")
        + name.encode()
        + len(content).to_bytes(4, "little")
        + content
    )


def name_payload(ns: str, name: str) -> bytes:
    return (
        len(ns).to_bytes(2, "little")
        + ns.encode()
        + len(name).to_bytes(2, "little")
        + name.encode()
    )


class BridgeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="sgvaultd-test-")
        parent, child = socket.socketpair()
        self.parent = parent
        self.proc = subprocess.Popen(
            [
                sys.executable,
                SCRIPT,
                "--fd",
                str(child.fileno()),
                "--data-dir",
                os.path.join(self.tmp.name, "vault"),
            ],
            pass_fds=(child.fileno(),),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        child.close()
        op, status, _request_id, payload = recv(parent)
        if status != STATUS_OK:
            stderr = self.proc.stderr.read().decode(errors="replace")
            self.fail(f"HELLO failed: status={status} payload={payload!r}\n{stderr}")

    def tearDown(self) -> None:
        try:
            if self.proc.poll() is None:
                send(self.parent, OP_SHUTDOWN)
                recv(self.parent)
            self.proc.wait(timeout=5)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            if self.proc.stderr is not None:
                self.proc.stderr.close()
            self.parent.close()
            self.tmp.cleanup()

    def test_roundtrip(self) -> None:
        send(self.parent, OP_PUT, put_payload("data", "k1", b"secret"))
        self.assertEqual(recv(self.parent)[1], STATUS_OK)

        send(self.parent, OP_GET, name_payload("data", "k1"))
        op, status, _, payload = recv(self.parent)
        self.assertEqual((op, status), (OP_GET, STATUS_OK))
        length = int.from_bytes(payload[:4], "little")
        self.assertEqual(payload[4:4 + length], b"secret")

        send(self.parent, OP_LIST, len("data").to_bytes(2, "little") + b"data")
        op, status, _, payload = recv(self.parent)
        self.assertEqual((op, status), (OP_LIST, STATUS_OK))
        count = int.from_bytes(payload[:4], "little")
        self.assertEqual(count, 1)
        name_len = int.from_bytes(payload[4:6], "little")
        self.assertEqual(payload[6:6 + name_len], b"k1")

        send(self.parent, OP_DELETE, name_payload("data", "k1"))
        self.assertEqual(recv(self.parent)[1], STATUS_OK)

        send(self.parent, OP_GET, name_payload("data", "k1"))
        self.assertEqual(recv(self.parent)[1], STATUS_NOT_FOUND)

    def test_status(self) -> None:
        send(self.parent, OP_STATUS)
        op, status, _, payload = recv(self.parent)
        self.assertEqual((op, status), (OP_STATUS, STATUS_OK))
        self.assertIn(b"dek_version", payload)


if __name__ == "__main__":
    unittest.main()
