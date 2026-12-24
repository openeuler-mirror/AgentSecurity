#!/usr/bin/env python3
"""Configuration tests for the etcd-only sgvaultd bridge.

    /opt/cvstore/venv/bin/python test_sgvaultd.py

The bridge no longer opens a local Vault; its SGIP framing is covered by the
Rust integration test (`crates/cvstore/tests/sg_credentials.rs`).
"""

from __future__ import annotations

import unittest

import sgvaultd


class ConfigTest(unittest.TestCase):
    def _raw(self, **overrides):
        etcd = {
            "endpoints": ["http://127.0.0.1:32379"],
            "namespace": "demo",
            "node_id": "node-a",
            "identity_cert_file": "/tmp/node.crt",
            "identity_key_file": "/tmp/node.key",
            "identity_ca_file": "/tmp/node-ca.crt",
            "fetch_timeout": 3.0,
        }
        etcd.update(overrides)
        return {"etcd": etcd}

    def test_etcd_config(self) -> None:
        cfg = sgvaultd.build_etcd_config(self._raw(), "/tmp/vault")
        self.assertIsNotNone(cfg.etcd)
        self.assertEqual(cfg.etcd.endpoints, ("http://127.0.0.1:32379",))
        self.assertEqual(cfg.etcd.node_id, "node-a")
        self.assertEqual(cfg.etcd.fetch_timeout, 3.0)
        self.assertEqual(cfg.etcd.client, "etcd3gw")
        self.assertIsNone(cfg.etcd.tls)
        self.assertEqual(cfg.etcd.node.cert_file, "/tmp/node.crt")
        self.assertEqual(cfg.etcd.node.key_file, "/tmp/node.key")
        self.assertEqual(cfg.etcd.trust.ca_file, "/tmp/node-ca.crt")
        self.assertEqual(cfg.etcd.trust.fingerprints, ())

    def test_trust_fingerprints_are_mapped(self) -> None:
        cfg = sgvaultd.build_etcd_config(
            self._raw(identity_ca_file="", trusted_cert_sha256=["aa:bb"]),
            "/tmp/vault",
        )
        self.assertEqual(cfg.etcd.trust.ca_file, "")
        self.assertEqual(cfg.etcd.trust.fingerprints, ("aa:bb",))

    def test_ca_and_fingerprints_together_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "alternatives"):
            sgvaultd.build_etcd_config(
                self._raw(trusted_cert_sha256=["aa:bb"]), "/tmp/vault"
            )

    def test_full_tls_is_mapped(self) -> None:
        cfg = sgvaultd.build_etcd_config(
            self._raw(
                tls={"ca_file": "/t/ca.pem", "cert_file": "/t/c.pem", "key_file": "/t/c.key"}
            ),
            "/tmp/vault",
        )
        self.assertIsNotNone(cfg.etcd.tls)
        self.assertEqual(cfg.etcd.tls.server_ca_file, "/t/ca.pem")
        self.assertEqual(cfg.etcd.tls.client_cert_file, "/t/c.pem")
        self.assertEqual(cfg.etcd.tls.client_key_file, "/t/c.key")

    def test_missing_etcd_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "etcd section is required"):
            sgvaultd.build_etcd_config({}, "/tmp/vault")

    def test_empty_endpoints_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "endpoints"):
            sgvaultd.build_etcd_config(self._raw(endpoints=[]), "/tmp/vault")

    def test_missing_identity_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "identity_cert_file"):
            sgvaultd.build_etcd_config(
                self._raw(identity_key_file=""), "/tmp/vault"
            )

    def test_missing_trust_anchor_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "identity_ca_file"):
            sgvaultd.build_etcd_config(
                self._raw(identity_ca_file=""), "/tmp/vault"
            )

    def test_partial_tls_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "tls requires"):
            sgvaultd.build_etcd_config(
                self._raw(tls={"ca_file": "/tmp/ca.pem"}),
                "/tmp/vault",
            )

    def test_non_positive_fetch_timeout_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "fetch_timeout"):
            sgvaultd.build_etcd_config(
                self._raw(fetch_timeout=0), "/tmp/vault"
            )


if __name__ == "__main__":
    unittest.main()
