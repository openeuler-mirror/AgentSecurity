import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "scripts" / "trust-bootstrap.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("trust_bootstrap", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tb = _load_module()


class FakeEtcd:
    def __init__(self, initial=None):
        self.data = dict(initial or {})
        self.puts = 0
        self.deleted_prefixes = []

    def put(self, key, value):
        self.data[key] = value
        self.puts += 1

    def delete_prefix(self, prefix):
        self.deleted_prefixes.append(prefix)
        for key in [key for key in self.data if key.startswith(prefix)]:
            del self.data[key]

    def range_prefix(self, prefix):
        return sorted(
            (key, value)
            for key, value in self.data.items()
            if key.startswith(prefix)
        )


class TrustBootstrapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl") or "/usr/bin/openssl"
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.certs = {}
        for name in ("node1", "node2"):
            key = cls.dir / f"{name}.key"
            cert = cls.dir / f"{name}.crt"
            subprocess.run(
                [
                    cls.openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                    "-days",
                    "1",
                    "-subj",
                    f"/CN={name}",
                    "-sha256",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            der, sha256, _ = tb.load_local_certificate(
                str(cert), openssl=cls.openssl
            )
            cls.certs[name] = {"path": cert, "der": der, "sha256": sha256}

        cls.token = bytes(range(32))
        cls.cvstore_bin = cls.dir / "cvstore"
        cls.cvstore_bin.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "sync-token" ]; then\n'
            f"    printf '%s\\n' '{cls.token.hex()}'\n"
            "    exit 0\n"
            "fi\n"
            "exit 2\n"
        )
        cls.cvstore_bin.chmod(0o755)
        cls.ip1 = "192.168.122.219"
        cls.ip2 = "192.168.122.215"
        cls.deploy_config = cls.dir / "config.yaml"
        cls.deploy_config.write_text(
            "cluster:\n"
            "  etcd_nodes:\n"
            f'    - "{cls.ip1}"\n'
            f'    - "{cls.ip2}"\n'
            "  cluster_nodes:\n"
            f'    - "{cls.ip1}"\n'
            f'    - "{cls.ip2}"\n'
        )
        cls.cvstore_config = cls.dir / "cvstore.json"
        cls.cvstore_config.write_text(
            json.dumps(
                {
                    "backend": "sg",
                    "backend_config": {
                        "vault_config": {
                            "etcd": {
                                "endpoints": ["http://127.0.0.1:32379"],
                                "node_id": "node-node1-abc",
                                "identity_cert_file": str(
                                    cls.certs["node1"]["path"]
                                ),
                                "identity_key_file": str(
                                    cls.dir / "node1.key"
                                ),
                            }
                        }
                    },
                }
            )
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _record(self, name="node1", node_id="node-node1-abc", node_ip=None):
        return tb.make_record(
            token=self.token,
            node_id=node_id,
            node_ip=node_ip or self.ip1,
            cert_der=self.certs[name]["der"],
        )

    def _raw(self, record):
        return json.dumps(record, separators=(",", ":")).encode()

    def _verified(self, record):
        return tb.verify_record(
            tb.PREFIX + record["node_id"],
            self._raw(record),
            token=self.token,
            cluster_nodes=[self.ip1, self.ip2],
            openssl=self.openssl,
        )

    def test_verify_record_accepts_valid_and_rejects_tampering(self):
        record = self._record()
        verified = tb.verify_record(
            tb.PREFIX + record["node_id"],
            self._raw(record),
            token=self.token,
            cluster_nodes=[self.ip1, self.ip2],
            openssl=self.openssl,
        )
        self.assertEqual(verified["node_ip"], self.ip1)
        self.assertEqual(verified["cert_sha256"], self.certs["node1"]["sha256"])

        tampered = dict(record)
        tampered["node_ip"] = self.ip2
        with self.assertRaisesRegex(tb.RecordError, "HMAC"):
            tb.verify_record(
                tb.PREFIX + record["node_id"],
                self._raw(tampered),
                token=self.token,
                cluster_nodes=[self.ip1, self.ip2],
                openssl=self.openssl,
            )

        tampered = dict(record)
        tampered["cert_sha256"] = "0" * 64
        with self.assertRaisesRegex(tb.RecordError, "cert_sha256"):
            tb.verify_record(
                tb.PREFIX + record["node_id"],
                self._raw(tampered),
                token=self.token,
                cluster_nodes=[self.ip1, self.ip2],
                openssl=self.openssl,
            )

        tampered = dict(record)
        tampered["hmac"] = "0" * 64
        with self.assertRaisesRegex(tb.RecordError, "HMAC"):
            tb.verify_record(
                tb.PREFIX + record["node_id"],
                self._raw(tampered),
                token=self.token,
                cluster_nodes=[self.ip1, self.ip2],
                openssl=self.openssl,
            )

        with self.assertRaisesRegex(tb.RecordError, "does not match key suffix"):
            tb.verify_record(
                tb.PREFIX + "other-node",
                self._raw(record),
                token=self.token,
                cluster_nodes=[self.ip1, self.ip2],
                openssl=self.openssl,
            )

    def test_verify_record_rejects_non_whitelisted_ip(self):
        record = self._record(node_ip="10.0.0.9")
        with self.assertRaisesRegex(tb.RecordError, "not in cluster_nodes"):
            tb.verify_record(
                tb.PREFIX + record["node_id"],
                self._raw(record),
                token=self.token,
                cluster_nodes=[self.ip1, self.ip2],
                openssl=self.openssl,
            )

    def test_build_bundle_requires_complete_whitelist(self):
        r1 = self._record("node1", "node-node1-abc", self.ip1)
        with self.assertRaises(tb.IncompleteBundleError) as err:
            tb.build_bundle([r1], [self.ip1, self.ip2], token=self.token)
        self.assertEqual(err.exception.missing, [self.ip2])

        r2 = self._record("node2", "node-node2-abc", self.ip2)
        bundle, meta = tb.build_bundle(
            [self._verified(r2), self._verified(r1)],
            [self.ip1, self.ip2],
            token=self.token,
        )
        self.assertEqual(bundle.count(b"BEGIN CERTIFICATE"), 2)
        shas = set()
        for block in bundle.split(b"-----END CERTIFICATE-----"):
            block = block.strip()
            if block:
                der = tb._der_from_pem(block + b"\n-----END CERTIFICATE-----\n")
                shas.add(tb.hashlib.sha256(der).hexdigest())
        self.assertEqual(
            shas,
            {self.certs["node1"]["sha256"], self.certs["node2"]["sha256"]},
        )
        self.assertEqual(
            [entry["node_ip"] for entry in meta["nodes"]], sorted([self.ip1, self.ip2])
        )
        self.assertEqual(meta["bundle_sha256"], tb.hashlib.sha256(bundle).hexdigest())

    def test_build_bundle_rejects_duplicate_node_ip(self):
        r1 = self._verified(self._record("node1", "node-node1-abc", self.ip1))
        r2 = self._verified(self._record("node2", "node-dup-abc", self.ip1))
        with self.assertRaises(tb.IncompleteBundleError) as err:
            tb.build_bundle([r1, r2], [self.ip1, self.ip2], token=self.token)
        self.assertIn(self.ip1, err.exception.duplicate_ips)
        self.assertIn(self.ip2, err.exception.missing)

    def test_sync_token_reading(self):
        self.assertEqual(tb.parse_sync_token(self.token.hex() + "\n"), self.token)

        with self.assertRaisesRegex(tb.ConfigError, "64 hex"):
            tb.parse_sync_token("abcd")
        with self.assertRaisesRegex(tb.ConfigError, "not valid hex"):
            tb.parse_sync_token("z" * 64)

        with self.assertRaisesRegex(tb.ConfigError, "cannot execute cvstore"):
            tb.read_sync_token(str(self.dir / "missing-cvstore"))

        bad_bin = self.dir / "bad-cvstore"
        bad_bin.write_text("#!/bin/sh\nprintf 'abcd\\n'\n")
        bad_bin.chmod(0o755)
        with self.assertRaisesRegex(tb.ConfigError, "64 hex"):
            tb.read_sync_token(str(bad_bin))

        fail_bin = self.dir / "fail-cvstore"
        fail_bin.write_text("#!/bin/sh\necho 'boom' >&2\nexit 7\n")
        fail_bin.chmod(0o755)
        with self.assertRaisesRegex(tb.ConfigError, "rc=7"):
            tb.read_sync_token(str(fail_bin))

    def test_cluster_nodes_validation(self):
        empty = self.dir / "empty.yaml"
        empty.write_text("cluster:\n  cluster_nodes: []\n")
        with self.assertRaisesRegex(tb.ConfigError, "must not be empty"):
            tb.parse_cluster_nodes(str(empty))

        bad = self.dir / "bad.yaml"
        bad.write_text('cluster:\n  cluster_nodes:\n    - "not-an-ip"\n')
        with self.assertRaisesRegex(tb.ConfigError, "not an IPv4"):
            tb.parse_cluster_nodes(str(bad))

        good = tb.parse_cluster_nodes(str(self.deploy_config))
        self.assertEqual(good, [self.ip1, self.ip2])

    def test_select_local_ip(self):
        self.assertEqual(
            tb.select_local_ip([self.ip1, self.ip2], {self.ip1}), self.ip1
        )
        with self.assertRaisesRegex(tb.ConfigError, "no local IPv4"):
            tb.select_local_ip([self.ip1, self.ip2], {"10.0.0.1"})
        with self.assertRaisesRegex(tb.ConfigError, "not in cluster.cluster_nodes"):
            tb.select_local_ip(
                [self.ip1, self.ip2], {self.ip1}, explicit="10.0.0.1"
            )

    def test_bootstrap_with_peer_and_idempotence(self):
        bundle_path = self.dir / "node-ca.pem"
        peer = tb.make_record(
            token=self.token,
            node_id="node-node2-abc",
            node_ip=self.ip2,
            cert_der=self.certs["node2"]["der"],
        )
        fake = FakeEtcd(
            {tb.PREFIX + peer["node_id"]: self._raw(peer)}
        )
        kwargs = dict(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=1,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        meta1 = tb.run_bootstrap(**kwargs)
        self.assertEqual(len(meta1["nodes"]), 2)
        bundle1 = bundle_path.read_bytes()
        self.assertEqual(bundle1.count(b"BEGIN CERTIFICATE"), 2)
        meta_file = self.dir / "node-ca.meta.json"
        self.assertTrue(meta_file.is_file())
        stored_meta = json.loads(meta_file.read_text())
        self.assertEqual(stored_meta["bundle_sha256"], meta1["bundle_sha256"])

        # The own record was published with a valid HMAC.
        own_key = tb.PREFIX + "node-node1-abc"
        self.assertIn(own_key, fake.data)
        tb.verify_record(
            own_key,
            fake.data[own_key],
            token=self.token,
            cluster_nodes=[self.ip1, self.ip2],
            openssl=self.openssl,
        )

        self.assertEqual(fake.puts, 2)  # node record + ready record
        meta2 = tb.run_bootstrap(**kwargs)
        self.assertEqual(bundle_path.read_bytes(), bundle1)
        self.assertEqual(fake.puts, 2)
        self.assertEqual(
            [entry["node_ip"] for entry in meta2["nodes"]], sorted([self.ip1, self.ip2])
        )

    def test_existing_bundle_skips_etcd(self):
        bundle_path = self.dir / "skip-node-ca.pem"
        peer = tb.make_record(
            token=self.token,
            node_id="node-node2-skip",
            node_ip=self.ip2,
            cert_der=self.certs["node2"]["der"],
        )
        fake = FakeEtcd({tb.PREFIX + peer["node_id"]: self._raw(peer)})
        meta1 = tb.run_bootstrap(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        self.assertEqual(fake.puts, 2)

        def forbidden_etcd(endpoints):
            raise AssertionError("etcd must not be contacted when bundle is reusable")

        meta2 = tb.run_bootstrap(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=forbidden_etcd,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        self.assertEqual(meta2["bundle_sha256"], meta1["bundle_sha256"])
        self.assertEqual(fake.puts, 2)
        self.assertTrue(
            all("cert_sha256" in node for node in meta2["nodes"])
        )

        # Tampering with the bundle invalidates reuse and forces resync.
        bundle_path.write_bytes(bundle_path.read_bytes() + b"junk")
        meta3 = tb.run_bootstrap(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        self.assertEqual(fake.puts, 4)
        self.assertEqual(meta3["bundle_sha256"], meta1["bundle_sha256"])

        # --force resynchronizes even when the local bundle is complete.
        tb.run_bootstrap(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
            force=True,
        )
        self.assertEqual(fake.puts, 6)

    def test_bootstrap_cleans_etcd_after_all_nodes_ready(self):
        bundle_path = self.dir / "cleanup-node-ca.pem"
        peer = tb.make_record(
            token=self.token,
            node_id="node-node2-clean",
            node_ip=self.ip2,
            cert_der=self.certs["node2"]["der"],
        )
        fake = FakeEtcd({tb.PREFIX + peer["node_id"]: self._raw(peer)})
        kwargs = dict(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            cvstore_bin=str(self.cvstore_bin),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        meta1 = tb.run_bootstrap(**kwargs)
        self.assertIn(tb.READY_PREFIX + self.ip1, fake.data)
        self.assertIn(tb.PREFIX + peer["node_id"], fake.data)
        self.assertEqual(fake.deleted_prefixes, [])

        peer_ready = tb.make_ready_record(
            token=self.token,
            node_id=peer["node_id"],
            node_ip=self.ip2,
            bundle_sha256=meta1["bundle_sha256"],
        )
        fake.data[tb.READY_PREFIX + self.ip2] = self._raw(peer_ready)
        tb.run_bootstrap(**dict(kwargs, force=True))

        self.assertFalse(
            any(
                key.startswith(tb.PREFIX) or key.startswith(tb.READY_PREFIX)
                for key in fake.data
            )
        )
        self.assertEqual(
            fake.deleted_prefixes, [tb.READY_PREFIX, tb.PREFIX]
        )

    def test_new_sync_token_forces_resync(self):
        bundle_path = self.dir / "token-change-node-ca.pem"
        peer = tb.make_record(
            token=self.token,
            node_id="node-node2-token",
            node_ip=self.ip2,
            cert_der=self.certs["node2"]["der"],
        )
        fake = FakeEtcd({tb.PREFIX + peer["node_id"]: self._raw(peer)})
        kwargs = dict(
            deploy_config=str(self.deploy_config),
            cvstore_config=str(self.cvstore_config),
            bundle_path=str(bundle_path),
            retry_timeout=0,
            local_ips_fn=lambda: {self.ip1},
            etcd_factory=lambda endpoints: fake,
            sleep_fn=lambda _: None,
            openssl=self.openssl,
        )
        meta1 = tb.run_bootstrap(
            cvstore_bin=str(self.cvstore_bin), **kwargs
        )
        self.assertEqual(fake.puts, 2)  # node record + ready record

        new_token = bytes(range(32, 64))
        new_bin = self.dir / "cvstore-new-token"
        new_bin.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "sync-token" ]; then\n'
            f"    printf '%s\\n' '{new_token.hex()}'\n"
            "    exit 0\n"
            "fi\n"
            "exit 2\n"
        )
        new_bin.chmod(0o755)
        new_peer = tb.make_record(
            token=new_token,
            node_id="node-node2-token",
            node_ip=self.ip2,
            cert_der=self.certs["node2"]["der"],
        )
        fake.data[tb.PREFIX + new_peer["node_id"]] = self._raw(new_peer)

        meta2 = tb.run_bootstrap(
            cvstore_bin=str(new_bin), **kwargs
        )
        self.assertEqual(
            meta2["sync_token_sha256"],
            tb.hashlib.sha256(new_token).hexdigest(),
        )
        self.assertNotEqual(
            meta1["sync_token_sha256"], meta2["sync_token_sha256"]
        )
        self.assertEqual(fake.puts, 4)

    def test_bootstrap_missing_peer_times_out(self):
        fake = FakeEtcd()
        with self.assertRaisesRegex(tb.BootstrapError, "timed out"):
            tb.run_bootstrap(
                deploy_config=str(self.deploy_config),
                cvstore_config=str(self.cvstore_config),
                cvstore_bin=str(self.cvstore_bin),
                bundle_path=str(self.dir / "missing-peer.pem"),
                retry_timeout=0,
                local_ips_fn=lambda: {self.ip1},
                etcd_factory=lambda endpoints: fake,
                sleep_fn=lambda _: None,
                openssl=self.openssl,
            )

    def test_bootstrap_missing_cvstore_fails_immediately(self):
        fake = FakeEtcd()
        with self.assertRaisesRegex(tb.ConfigError, "cannot execute cvstore"):
            tb.run_bootstrap(
                deploy_config=str(self.deploy_config),
                cvstore_config=str(self.cvstore_config),
                cvstore_bin=str(self.dir / "no-such-cvstore"),
                bundle_path=str(self.dir / "no-token.pem"),
                retry_timeout=0,
                local_ips_fn=lambda: {self.ip1},
                etcd_factory=lambda endpoints: fake,
                sleep_fn=lambda _: None,
                openssl=self.openssl,
            )

    def test_bootstrap_local_ip_not_whitelisted_fails_immediately(self):
        fake = FakeEtcd()
        with self.assertRaisesRegex(tb.ConfigError, "no local IPv4"):
            tb.run_bootstrap(
                deploy_config=str(self.deploy_config),
                cvstore_config=str(self.cvstore_config),
                cvstore_bin=str(self.cvstore_bin),
                bundle_path=str(self.dir / "bad-ip.pem"),
                retry_timeout=0,
                local_ips_fn=lambda: {"10.0.0.1"},
                etcd_factory=lambda endpoints: fake,
                sleep_fn=lambda _: None,
                openssl=self.openssl,
            )


if __name__ == "__main__":
    unittest.main()
