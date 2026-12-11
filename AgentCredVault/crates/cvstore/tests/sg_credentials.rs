//! End-to-end tests for the security_gateway backend.
//!
//! The test starts the real `cvstore` binary with `backend-sg`, connects to
//! its AF_UNIX socket, and speaks CSIP. The resulting path is:
//!
//! ```text
//! test -> CSIP -> cvstore -> SgBackend -> SGIP -> sgvaultd.py -> Vault
//! ```
//!
//! Run with:
//!
//! ```bash
//! CVSTORE_SG_PYTHON=/opt/cvstore/venv/bin/python \
//! CVSTORE_REQUIRE_SG=1 \
//! cargo test -p cvstore --test sg_credentials -- --nocapture
//! ```
//!
//! `CVSTORE_SG_PYTHON` must point to a Python with `security_gateway`
//! installed. Without it the tests print `SKIP` and return; setting
//! `CVSTORE_REQUIRE_SG` makes a missing interpreter a hard failure instead.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const HEADER_LEN: usize = 20;
const MAX_PAYLOAD: usize = 8 * 1024 * 1024;

const MSG_REQUEST: u8 = 0;
const MSG_RESPONSE: u8 = 1;

const OP_DATA_PUT: u8 = 5;
const OP_DATA_GET: u8 = 6;
const OP_DATA_DELETE: u8 = 7;
const OP_DATA_LIST: u8 = 8;

const STATUS_OK: u16 = 0;
const STATUS_NOT_FOUND: u16 = 1;

const FAKE_CRED: &str = "fcred-0123456789abcdef0123456789abcdef";
const SECRET_V1: &str = "sk-sg-integration-secret-v1";

fn python_or_skip() -> Option<PathBuf> {
    if let Some(path) = env::var_os("CVSTORE_SG_PYTHON") {
        return Some(PathBuf::from(path));
    }
    if env::var_os("CVSTORE_REQUIRE_SG").is_some() {
        panic!(
            "CVSTORE_REQUIRE_SG is set but CVSTORE_SG_PYTHON is missing; \
             point it at a Python with security_gateway installed"
        );
    }
    eprintln!("SKIP: set CVSTORE_SG_PYTHON to a Python with security_gateway installed");
    None
}

fn etcd_endpoint_or_skip() -> Option<String> {
    if let Some(endpoint) = env::var_os("CVSTORE_SG_ETCD_ENDPOINT") {
        return Some(endpoint.to_string_lossy().into_owned());
    }
    if env::var_os("CVSTORE_REQUIRE_SG_ETCD").is_some() {
        panic!("CVSTORE_REQUIRE_SG_ETCD is set but CVSTORE_SG_ETCD_ENDPOINT is missing");
    }
    eprintln!("SKIP: set CVSTORE_SG_ETCD_ENDPOINT to run the etcd tests");
    None
}

fn script_path() -> PathBuf {
    env::var_os("CVSTORE_SG_SCRIPT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("scripts")
                .join("sgvaultd.py")
        })
}

fn temp_root() -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "cvstore-sg-credentials-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir(&root).expect("create temporary root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod temporary root");
    root
}

struct SgStore {
    child: Option<Child>,
    root: PathBuf,
    socket: PathBuf,
    config: PathBuf,
}

impl SgStore {
    fn launch_with_cvstore_config(
        python: PathBuf,
        script: PathBuf,
        vault_config: Value,
    ) -> SgStore {
        let root = temp_root();
        let config_path = root.join("cvstore.json");
        let config = json!({
            "backend": "sg",
            "backend_config": {
                "python": python,
                "script": script,
                "data_dir": root.join("vault"),
                "vault_config": vault_config,
            }
        });
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&config).expect("encode cvstore config"),
        )
        .expect("write cvstore config");
        let mut store = SgStore {
            child: None,
            socket: root.join("store.sock"),
            root,
            config: config_path,
        };
        store.spawn();
        store.wait_ready();
        store
    }

    fn spawn(&mut self) {
        let child = Command::new(env!("CARGO_BIN_EXE_cvstore"))
            .arg("run")
            .arg("--socket")
            .arg(&self.socket)
            .arg("--allow-uid")
            .arg(unsafe { libc::geteuid() }.to_string())
            .arg("--config")
            .arg(&self.config)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn cvstore");
        self.child = Some(child);
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().expect("wait for cvstore") {
                    panic!("cvstore exited before its socket became ready: {status}");
                }
            }
            if UnixStream::connect(&self.socket).is_ok() {
                return;
            }
            if Instant::now() >= deadline {
                panic!(
                    "cvstore socket {} was not ready within 30s",
                    self.socket.display()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn client(&self) -> Csip {
        Csip::connect(&self.socket)
    }

    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => {}
        }

        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {}
                Err(_) => break,
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for SgStore {
    fn drop(&mut self) {
        self.stop();
        if env::var_os("CVSTORE_KEEP_SG_TEST_DIR").is_some() {
            eprintln!(
                "kept security_gateway test directory: {}",
                self.root.display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct Csip {
    stream: UnixStream,
    next_id: u64,
}

impl Csip {
    fn connect(path: &Path) -> Csip {
        let stream =
            UnixStream::connect(path).unwrap_or_else(|e| panic!("connect {}: {e}", path.display()));
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .expect("set write timeout");
        Csip { stream, next_id: 1 }
    }

    fn call(&mut self, op: u8, payload: &[u8]) -> (u16, Vec<u8>) {
        let id = self.next_id;
        self.next_id += 1;

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(b"CSIP");
        header[4..6].copy_from_slice(&1u16.to_le_bytes());
        header[6] = MSG_REQUEST;
        header[7] = op;
        header[8..16].copy_from_slice(&id.to_le_bytes());
        header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        self.stream.write_all(&header).expect("write CSIP header");
        self.stream.write_all(payload).expect("write CSIP payload");
        self.stream.flush().expect("flush CSIP request");

        let mut response_header = [0u8; HEADER_LEN];
        self.stream
            .read_exact(&mut response_header)
            .expect("read CSIP response header");
        assert_eq!(&response_header[0..4], b"CSIP", "response magic");
        assert_eq!(
            u16::from_le_bytes([response_header[4], response_header[5]]),
            1,
            "response version"
        );
        assert_eq!(response_header[6], MSG_RESPONSE, "response msg_type");
        assert_eq!(response_header[7], op, "response opcode echo");
        assert_eq!(
            u64::from_le_bytes(response_header[8..16].try_into().expect("8 bytes")),
            id,
            "response request_id echo"
        );

        let len = u32::from_le_bytes(response_header[16..20].try_into().expect("4 bytes")) as usize;
        assert!(len <= MAX_PAYLOAD, "response payload is too large");
        let mut body = vec![0u8; len];
        self.stream
            .read_exact(&mut body)
            .expect("read CSIP response body");
        assert!(body.len() >= 2, "response is shorter than its status");
        (u16::from_le_bytes([body[0], body[1]]), body[2..].to_vec())
    }

    fn put(&mut self, name: &str, content: &[u8]) {
        let mut payload = Vec::with_capacity(2 + name.len() + 4 + content.len());
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(content.len() as u32).to_le_bytes());
        payload.extend_from_slice(content);

        let (status, body) = self.call(OP_DATA_PUT, &payload);
        assert_eq!(status, STATUS_OK, "PUT {name} failed");
        assert!(body.is_empty(), "PUT {name} returned an unexpected body");
    }

    fn get(&mut self, name: &str) -> Option<Vec<u8>> {
        let (status, body) = self.call(OP_DATA_GET, &name_payload(name));
        match status {
            STATUS_OK => {
                assert!(body.len() >= 4, "GET {name} returned a short body");
                let len = u32::from_le_bytes(body[0..4].try_into().expect("4 bytes")) as usize;
                assert_eq!(body.len(), 4 + len, "GET {name} returned a malformed body");
                Some(body[4..].to_vec())
            }
            STATUS_NOT_FOUND => None,
            other => panic!("GET {name} failed with status {other}"),
        }
    }

    fn delete(&mut self, name: &str) -> bool {
        let (status, body) = self.call(OP_DATA_DELETE, &name_payload(name));
        assert!(body.is_empty(), "DELETE {name} returned an unexpected body");
        match status {
            STATUS_OK => true,
            STATUS_NOT_FOUND => false,
            other => panic!("DELETE {name} failed with status {other}"),
        }
    }

    fn list(&mut self) -> Vec<String> {
        let (status, body) = self.call(OP_DATA_LIST, &[]);
        assert_eq!(status, STATUS_OK, "LIST failed");
        assert!(body.len() >= 4, "LIST returned a short body");
        let count = u32::from_le_bytes(body[0..4].try_into().expect("4 bytes")) as usize;
        let mut offset = 4usize;
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            assert!(
                offset + 2 <= body.len(),
                "LIST returned a truncated name length"
            );
            let len =
                u16::from_le_bytes(body[offset..offset + 2].try_into().expect("2 bytes")) as usize;
            offset += 2;
            assert!(offset + len <= body.len(), "LIST returned a truncated name");
            names.push(
                String::from_utf8(body[offset..offset + len].to_vec())
                    .expect("LIST returned a non-UTF-8 name"),
            );
            offset += len;
        }
        assert_eq!(offset, body.len(), "LIST returned trailing bytes");
        names
    }
}

fn name_payload(name: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + name.len());
    payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload
}

fn credential_json(secret: &str) -> Vec<u8> {
    format!(
        r#"{{"schema_version":1,"name":"sg-integration","type":"https","user_id":"tester","user_name":"tester","fake_cred":"{}","real_cred":"{}","allowed_hosts":["api.example.com"]}}"#,
        FAKE_CRED, secret
    )
    .into_bytes()
}

fn credential_key() -> String {
    // CSIP names are relative to the fixed `data` namespace; `Store` maps
    // this to the backend path `data/<name>`.
    FAKE_CRED.to_string()
}

fn openssl_identity(root: &Path) -> (PathBuf, PathBuf) {
    let key = root.join("node.key");
    let cert = root.join("node.crt");
    let key_status = Command::new("openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
        ])
        .arg(&key)
        .status()
        .expect("run openssl ecparam");
    assert!(key_status.success(), "openssl ecparam failed");
    let cert_status = Command::new("openssl")
        .args(["req", "-new", "-x509", "-key"])
        .arg(&key)
        .args(["-out"])
        .arg(&cert)
        .args(["-days", "1", "-subj", "/CN=sg-etcd-test"])
        .status()
        .expect("run openssl req");
    assert!(cert_status.success(), "openssl req failed");
    (cert, key)
}

#[test]
fn sg_etcd_mode_roundtrip() {
    let Some(python) = python_or_skip() else {
        return;
    };
    let Some(endpoint) = etcd_endpoint_or_skip() else {
        return;
    };

    let identity_root = temp_root();
    let (cert, key) = openssl_identity(&identity_root);
    let namespace = format!(
        "cvtest-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let vault_config = json!({
        "etcd": {
            "endpoints": [endpoint],
            "namespace": namespace,
            "node_id": "sg-etcd-test",
            "identity_cert_file": cert.display().to_string(),
            "identity_key_file": key.display().to_string(),
            "identity_ca_file": cert.display().to_string(),
            "fetch_timeout": 10.0,
        }
    });

    let store = SgStore::launch_with_cvstore_config(python, script_path(), vault_config);
    let mut client = store.client();
    let object_name = credential_key();
    let value = credential_json(SECRET_V1);

    client.put(&object_name, &value);
    assert!(
        client.get(&object_name).as_deref() == Some(value.as_slice()),
        "GET after PUT through etcd returned different content"
    );
    assert!(
        client.list().iter().any(|name| name == FAKE_CRED),
        "LIST through etcd did not contain {FAKE_CRED}"
    );
    assert!(client.delete(&object_name), "DELETE through etcd failed");
    assert!(
        client.get(&object_name).is_none(),
        "GET after DELETE through etcd returned content"
    );

    let _ = fs::remove_dir_all(identity_root);
}
