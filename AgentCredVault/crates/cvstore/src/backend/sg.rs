//! storage backend backed by a supervised `security_gateway` child process.
//!
//! `cvstore` keeps its `Backend` contract; the actual storage is delegated to
//! `sgvaultd.py` over an `SGIP` socketpair: a small versioned, length-prefixed
//! protocol defined here and implemented by the bridge script.
//!
//! The child is started once, lowered to a dedicated uid, and supervised by a
//! background thread. Requests are serialised because the child owns the
//! single exclusive `Vault` open. A dead child is restarted with exponential
//! backoff; requests while it is down fail with `Unavailable` rather than
//! waiting forever.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use super::{Backend, BackendError, DeleteOutcome, StoragePath};

const MAGIC: &[u8; 4] = b"SGV1";
const HEADER_LEN: usize = 15;
const MAX_PAYLOAD: usize = 8 * 1024 * 1024;
const MAX_CONTENT: usize = 4 * 1024 * 1024;
const MAX_SEGMENT: usize = 128;

/// How long cvstore waits for the child's HELLO after spawning it.
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one request may take before the child is killed and restarted.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

const KIND_REQUEST: u8 = 1;
const KIND_RESPONSE: u8 = 2;

const OP_HELLO: u8 = 1;
const OP_PUT: u8 = 2;
const OP_GET: u8 = 3;
const OP_DELETE: u8 = 4;
const OP_LIST: u8 = 5;
const OP_STATUS: u8 = 6;
const OP_SHUTDOWN: u8 = 7;

const STATUS_OK: u8 = 0;
const STATUS_NOT_FOUND: u8 = 1;
const STATUS_INVALID: u8 = 2;
const STATUS_TOO_LARGE: u8 = 3;
const STATUS_CORRUPT: u8 = 4;
const STATUS_UNAVAILABLE: u8 = 5;
const STATUS_INTERNAL: u8 = 6;
const STATUS_UNSUPPORTED: u8 = 7;

/// Settings for the security_gateway backend.
#[derive(Clone, Debug)]
pub struct SgConfig {
    /// Python interpreter that has `security_gateway` installed.
    pub python: PathBuf,
    /// The `sgvaultd.py` bridge script.
    pub script: PathBuf,
    /// The directory `Vault.open` uses (normally `<data>/vault`).
    pub data_dir: PathBuf,
    /// Inline security_gateway config, sent to the child on stdin.
    pub vault_config: Value,
    /// uid the child is lowered to; requires `gid` as well.
    pub uid: Option<u32>,
    /// gid the child is lowered to; requires `uid` as well.
    pub gid: Option<u32>,
    /// How long to wait for the child's HELLO after spawning it.
    pub ready_timeout: Duration,
    /// How long one request may take before the child is killed.
    pub request_timeout: Duration,
}

/// JSON form of [`SgConfig`] used by the cvstore config file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SgJsonConfig {
    pub python: PathBuf,
    pub script: PathBuf,
    pub data_dir: PathBuf,
    pub vault_config: Value,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub ready_timeout_ms: Option<u64>,
    #[serde(default)]
    pub request_timeout_ms: Option<u64>,
}

impl From<SgJsonConfig> for SgConfig {
    fn from(cfg: SgJsonConfig) -> SgConfig {
        SgConfig {
            python: cfg.python,
            script: cfg.script,
            data_dir: cfg.data_dir,
            vault_config: cfg.vault_config,
            uid: cfg.uid,
            gid: cfg.gid,
            ready_timeout: cfg
                .ready_timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_READY_TIMEOUT),
            request_timeout: cfg
                .request_timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT),
        }
    }
}

#[derive(Debug)]
struct Frame {
    kind: u8,
    op: u8,
    status: u8,
    id: u32,
    payload: Vec<u8>,
}

fn proto_err(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn write_frame(
    stream: &mut UnixStream,
    kind: u8,
    op: u8,
    status: u8,
    id: u32,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(proto_err("payload too large"));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(kind);
    out.push(op);
    out.push(status);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    stream.write_all(&out)
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Frame> {
    let mut head = [0u8; HEADER_LEN];
    stream.read_exact(&mut head)?;
    if &head[0..4] != MAGIC {
        return Err(proto_err("bad magic"));
    }
    let kind = head[4];
    let op = head[5];
    let status = head[6];
    let id = u32::from_le_bytes(head[7..11].try_into().expect("4 bytes"));
    let len = u32::from_le_bytes(head[11..15].try_into().expect("4 bytes")) as usize;
    if len > MAX_PAYLOAD {
        return Err(proto_err("payload too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(Frame {
        kind,
        op,
        status,
        id,
        payload,
    })
}

struct Conn {
    child: Child,
    stream: UnixStream,
}

impl Conn {
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn shutdown(&mut self) {
        let _ = self.stream.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = self.stream.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = write_frame(&mut self.stream, KIND_REQUEST, OP_SHUTDOWN, 0, 0, &[]);
        let _ = read_frame(&mut self.stream);

        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {}
                Err(_) => break,
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.kill();
    }
}

enum Event {
    Call(Call),
    Stop,
}

struct Call {
    op: u8,
    id: u32,
    payload: Vec<u8>,
    reply: SyncSender<Result<Frame, BackendError>>,
}

/// The `security_gateway` storage backend.
pub struct SgBackend {
    tx: Option<SyncSender<Event>>,
    join: Mutex<Option<JoinHandle<()>>>,
    cfg: SgConfig,
    shutdown_stream: Arc<Mutex<Option<UnixStream>>>,
    next_id: AtomicU32,
}

impl SgBackend {
    /// Start the child, wait for it to become ready, and return the backend.
    pub fn open(cfg: SgConfig) -> Result<Self, BackendError> {
        let (tx, rx) = mpsc::sync_channel(64);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let slot: Arc<Mutex<Option<UnixStream>>> = Arc::new(Mutex::new(None));

        let join = std::thread::Builder::new()
            .name("cvstore-sg-supervisor".to_string())
            .spawn({
                let cfg = cfg.clone();
                let slot = Arc::clone(&slot);
                move || supervise(cfg, rx, ready_tx, slot)
            })
            .map_err(|_| BackendError::Internal)?;

        match ready_rx.recv_timeout(cfg.ready_timeout + Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(Self {
                tx: Some(tx),
                join: Mutex::new(Some(join)),
                cfg,
                shutdown_stream: slot,
                next_id: AtomicU32::new(1),
            }),
            Ok(Err(message)) => {
                eprintln!("cvstore: security_gateway backend failed to start: {message}");
                let _ = tx.try_send(Event::Stop);
                drop(tx);
                wake(&slot);
                let _ = join.join();
                Err(BackendError::Io)
            }
            Err(_) => {
                eprintln!(
                    "cvstore: security_gateway backend not ready within {:?}",
                    cfg.ready_timeout
                );
                let _ = tx.try_send(Event::Stop);
                drop(tx);
                wake(&slot);
                let _ = join.join();
                Err(BackendError::Io)
            }
        }
    }

    fn call(&self, op: u8, payload: Vec<u8>) -> Result<Frame, BackendError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .as_ref()
            .ok_or(BackendError::Io)?
            .try_send(Event::Call(Call {
                op,
                id,
                payload,
                reply: reply_tx,
            }))
            .map_err(|_| BackendError::Io)?;
        reply_rx
            .recv_timeout(self.cfg.request_timeout)
            .map_err(|_| BackendError::Io)?
    }
}

impl Drop for SgBackend {
    fn drop(&mut self) {
        // Take the sender so the supervisor also observes Disconnected when the
        // queue was full and Stop could not be enqueued.
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(Event::Stop);
        }
        wake(&self.shutdown_stream);
        if let Some(join) = self.join.lock().expect("sg join lock").take() {
            let _ = join.join();
        }
    }
}

fn wake(slot: &Arc<Mutex<Option<UnixStream>>>) {
    if let Ok(guard) = slot.lock() {
        if let Some(stream) = guard.as_ref() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn supervise(
    cfg: SgConfig,
    rx: Receiver<Event>,
    ready: SyncSender<Result<(), String>>,
    slot: Arc<Mutex<Option<UnixStream>>>,
) {
    let mut conn: Option<Conn> = None;
    let mut backoff = Duration::from_millis(100);
    let mut first = true;
    // The readiness deadline covers the whole first-start attempt: transient
    // etcd/Vault startup failures are retried until it expires.
    let ready_deadline = Instant::now() + cfg.ready_timeout;
    let mut last_error = String::from("security_gateway backend not ready");

    'outer: loop {
        while conn.is_none() {
            if first && Instant::now() >= ready_deadline {
                let _ = ready.send(Err(last_error));
                break 'outer;
            }
            match spawn_and_hello(&cfg, &slot) {
                Ok(child) => {
                    eprintln!(
                        "cvstore: security_gateway backend started (pid={})",
                        child.child.id()
                    );
                    conn = Some(child);
                    backoff = Duration::from_millis(100);
                    if first {
                        let _ = ready.send(Ok(()));
                        first = false;
                    }
                }
                Err(message) => {
                    if first {
                        last_error = message.clone();
                    } else {
                        eprintln!("cvstore: security_gateway backend restart failed: {message}");
                    }
                    if first && Instant::now() >= ready_deadline {
                        let _ = ready.send(Err(message));
                        break 'outer;
                    }
                    if first {
                        eprintln!(
                            "cvstore: security_gateway backend not ready; retrying: {message}"
                        );
                    }
                    if let Ok(mut guard) = slot.lock() {
                        *guard = None;
                    }

                    // Fail the requests that arrive while we back off, so a
                    // caller does not sit on the request timeout for every
                    // restart attempt.
                    let deadline = Instant::now() + backoff;
                    loop {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        match rx.recv_timeout(deadline - now) {
                            Ok(Event::Call(call)) => {
                                let _ = call.reply.send(Err(BackendError::Io));
                            }
                            Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => {
                                break 'outer;
                            }
                            Err(RecvTimeoutError::Timeout) => break,
                        }
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            }
        }

        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Event::Call(call)) => {
                let result = forward(conn.as_mut().expect("connection is checked"), &call);
                let broken = result.is_err();
                let _ = call.reply.send(result);
                if broken {
                    eprintln!("cvstore: security_gateway backend connection lost; restarting");
                    if let Some(mut child) = conn.take() {
                        child.kill();
                    }
                    if let Ok(mut guard) = slot.lock() {
                        *guard = None;
                    }
                }
            }
            Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if let Some(child) = conn.as_mut() {
                    if let Ok(Some(_)) = child.child.try_wait() {
                        conn = None;
                        if let Ok(mut guard) = slot.lock() {
                            *guard = None;
                        }
                    }
                }
            }
        }
    }

    if let Some(mut child) = conn.take() {
        child.shutdown();
    }
}

fn spawn_and_hello(cfg: &SgConfig, slot: &Arc<Mutex<Option<UnixStream>>>) -> Result<Conn, String> {
    let (mut parent, child_end) = UnixStream::pair().map_err(|e| e.to_string())?;
    let child_fd = child_end.as_raw_fd();
    let uid = cfg.uid;
    let gid = cfg.gid;

    let mut command = Command::new(&cfg.python);
    // 不用 -I：openEuler 的 site.py 只在用户站点可用时把 /usr/local 加入
    // PREFIXES，隔离模式会让 pip 安装的 security_gateway 等包不可见。
    // 环境隔离由下面的 env_clear() + 最小 PATH 保证。
    command
        .arg(&cfg.script)
        .arg("--data-dir")
        .arg(&cfg.data_dir);
    command
        .arg("--config-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1");

    unsafe {
        command.pre_exec(move || {
            if let Some(gid) = gid {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(uid) = uid {
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::dup2(child_fd, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", cfg.python.display()))?;
    drop(child_end);

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "security_gateway child has no stdin pipe".to_string())?;
    serde_json::to_writer(&mut stdin, &cfg.vault_config)
        .map_err(|e| format!("write security_gateway config to stdin: {e}"))?;
    // EOF tells sgvaultd.py that the JSON document is complete.
    drop(stdin);

    // Expose the stream so `SgBackend::open`/`drop` can interrupt a stuck
    // HELLO read or a request in flight.
    if let Ok(clone) = parent.try_clone() {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(clone);
        }
    }

    let handshake = (|| -> Result<(), String> {
        parent
            .set_read_timeout(Some(cfg.ready_timeout))
            .map_err(|e| format!("set ready timeout: {e}"))?;
        let frame = read_frame(&mut parent).map_err(|e| format!("read HELLO: {e}"))?;
        if frame.kind != KIND_RESPONSE || frame.op != OP_HELLO {
            return Err(format!(
                "unexpected HELLO frame: kind={} op={}",
                frame.kind, frame.op
            ));
        }
        if frame.status != STATUS_OK {
            let message = String::from_utf8_lossy(&frame.payload).into_owned();
            return Err(format!("HELLO failed: status={} {message}", frame.status));
        }
        Ok(())
    })();
    if let Err(message) = handshake {
        let _ = child_kill(child);
        return Err(message);
    }

    let _ = parent.set_read_timeout(Some(cfg.request_timeout));
    let _ = parent.set_write_timeout(Some(cfg.request_timeout));
    Ok(Conn {
        child,
        stream: parent,
    })
}

fn child_kill(mut child: Child) -> io::Result<()> {
    let _ = child.kill();
    child.wait().map(|_| ())
}

fn forward(conn: &mut Conn, call: &Call) -> Result<Frame, BackendError> {
    write_frame(
        &mut conn.stream,
        KIND_REQUEST,
        call.op,
        0,
        call.id,
        &call.payload,
    )
    .map_err(|_| BackendError::Io)?;
    let frame = read_frame(&mut conn.stream).map_err(|_| BackendError::Io)?;
    if frame.kind != KIND_RESPONSE || frame.op != call.op || frame.id != call.id {
        return Err(BackendError::Internal);
    }
    Ok(frame)
}

fn split_path(path: &StoragePath) -> Result<(String, String), BackendError> {
    let segments = path.segments();
    if segments.len() != 2 {
        return Err(BackendError::InvalidPath);
    }
    Ok((segment(&segments[0])?, segment(&segments[1])?))
}

fn segment(raw: &[u8]) -> Result<String, BackendError> {
    if raw.is_empty() || raw.len() > MAX_SEGMENT {
        return Err(BackendError::InvalidPath);
    }
    let text = std::str::from_utf8(raw).map_err(|_| BackendError::InvalidPath)?;
    if text == "." || text == ".." || text.contains('/') || text.contains('\0') {
        return Err(BackendError::InvalidPath);
    }
    Ok(text.to_string())
}

fn push_u16(out: &mut Vec<u8>, value: usize) -> Result<(), BackendError> {
    if value > u16::MAX as usize {
        return Err(BackendError::InvalidPath);
    }
    out.extend_from_slice(&(value as u16).to_le_bytes());
    Ok(())
}

fn encode_ns_name(ns: &str, name: &str) -> Result<Vec<u8>, BackendError> {
    let mut out = Vec::with_capacity(4 + ns.len() + name.len());
    push_u16(&mut out, ns.len())?;
    out.extend_from_slice(ns.as_bytes());
    push_u16(&mut out, name.len())?;
    out.extend_from_slice(name.as_bytes());
    Ok(out)
}

fn encode_put(ns: &str, name: &str, content: &[u8]) -> Result<Vec<u8>, BackendError> {
    if content.len() > MAX_CONTENT {
        return Err(BackendError::TooLarge);
    }
    let mut out = encode_ns_name(ns, name)?;
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
    Ok(out)
}

fn encode_ns(ns: &str) -> Result<Vec<u8>, BackendError> {
    let mut out = Vec::with_capacity(2 + ns.len());
    push_u16(&mut out, ns.len())?;
    out.extend_from_slice(ns.as_bytes());
    Ok(out)
}

fn decode_content(payload: &[u8]) -> Result<Vec<u8>, BackendError> {
    if payload.len() < 4 {
        return Err(BackendError::Corrupt);
    }
    let len = u32::from_le_bytes(payload[0..4].try_into().expect("4 bytes")) as usize;
    if payload.len() != 4 + len {
        return Err(BackendError::Corrupt);
    }
    Ok(payload[4..].to_vec())
}

fn decode_names(payload: &[u8]) -> Result<Vec<Vec<u8>>, BackendError> {
    if payload.len() < 4 {
        return Err(BackendError::Corrupt);
    }
    let count = u32::from_le_bytes(payload[0..4].try_into().expect("4 bytes")) as usize;
    let mut offset = 4;
    let mut names = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        if offset + 2 > payload.len() {
            return Err(BackendError::Corrupt);
        }
        let len =
            u16::from_le_bytes(payload[offset..offset + 2].try_into().expect("2 bytes")) as usize;
        offset += 2;
        if offset + len > payload.len() {
            return Err(BackendError::Corrupt);
        }
        names.push(payload[offset..offset + len].to_vec());
        offset += len;
    }
    if offset != payload.len() {
        return Err(BackendError::Corrupt);
    }
    Ok(names)
}

fn map_status(status: u8) -> BackendError {
    match status {
        STATUS_INVALID => BackendError::InvalidPath,
        STATUS_TOO_LARGE => BackendError::TooLarge,
        STATUS_CORRUPT => BackendError::Corrupt,
        STATUS_UNAVAILABLE | STATUS_NOT_FOUND => BackendError::Io,
        STATUS_UNSUPPORTED => BackendError::Unsupported,
        STATUS_INTERNAL => BackendError::Internal,
        _ => BackendError::Internal,
    }
}

impl Backend for SgBackend {
    fn read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError> {
        let (ns, name) = split_path(path)?;
        let frame = self.call(OP_GET, encode_ns_name(&ns, &name)?)?;
        match frame.status {
            STATUS_OK => Ok(Some(decode_content(&frame.payload)?)),
            STATUS_NOT_FOUND => Ok(None),
            status => Err(map_status(status)),
        }
    }

    fn write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError> {
        if value.len() > MAX_CONTENT {
            return Err(BackendError::TooLarge);
        }
        let (ns, name) = split_path(path)?;
        let frame = self.call(OP_PUT, encode_put(&ns, &name, value)?)?;
        match frame.status {
            STATUS_OK => Ok(()),
            status => Err(map_status(status)),
        }
    }

    fn delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError> {
        let (ns, name) = split_path(path)?;
        let frame = self.call(OP_DELETE, encode_ns_name(&ns, &name)?)?;
        match frame.status {
            STATUS_OK => Ok(DeleteOutcome::Deleted),
            STATUS_NOT_FOUND => Ok(DeleteOutcome::NotFound),
            status => Err(map_status(status)),
        }
    }

    fn list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError> {
        let segments = dir.segments();
        if segments.len() != 1 {
            return Err(BackendError::InvalidPath);
        }
        let ns = segment(&segments[0])?;
        let frame = self.call(OP_LIST, encode_ns(&ns)?)?;
        match frame.status {
            STATUS_OK => decode_names(&frame.payload),
            status => Err(map_status(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().expect("socketpair")
    }

    #[test]
    fn frame_roundtrip() {
        let (mut writer, mut reader) = pair();
        write_frame(&mut writer, KIND_REQUEST, OP_GET, 0, 7, b"hello").expect("write");
        let frame = read_frame(&mut reader).expect("read");
        assert_eq!(frame.kind, KIND_REQUEST);
        assert_eq!(frame.op, OP_GET);
        assert_eq!(frame.status, 0);
        assert_eq!(frame.id, 7);
        assert_eq!(frame.payload, b"hello");
    }

    #[test]
    fn frame_rejects_bad_magic() {
        let (mut writer, mut reader) = pair();
        let mut bytes = vec![b'X'; HEADER_LEN];
        bytes[11..15].copy_from_slice(&0u32.to_le_bytes());
        writer.write_all(&bytes).expect("write");
        assert!(read_frame(&mut reader).is_err());
    }

    #[test]
    fn path_mapping() {
        let object = StoragePath::new(vec![b"data".to_vec(), b"k1".to_vec()]).unwrap();
        assert_eq!(
            split_path(&object).unwrap(),
            ("data".to_string(), "k1".to_string())
        );

        let namespace = StoragePath::new(vec![b"data".to_vec()]).unwrap();
        assert!(split_path(&namespace).is_err());

        let bad = StoragePath::new(vec![b"data".to_vec(), vec![0xff]]).unwrap();
        assert!(split_path(&bad).is_err());
    }

    #[test]
    fn payload_codecs() {
        let payload = encode_ns_name("data", "k1").unwrap();
        assert_eq!(&payload[0..2], &4u16.to_le_bytes());
        assert_eq!(&payload[2..6], b"data");

        let names = decode_names(&{
            let mut out = 1u32.to_le_bytes().to_vec();
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(b"k1");
            out
        })
        .unwrap();
        assert_eq!(names, vec![b"k1".to_vec()]);
    }
}
