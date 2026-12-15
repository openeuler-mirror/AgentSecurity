//! AF_UNIX server and CSIP wire codec: accept loop, `SO_PEERCRED` gate,
//! framing, request parsing, response encoding and dispatch.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::store::{
    Request, Response, Status, Store, DATA_CONTENT_MAX, DATA_NAME_MAX, MAX_PAYLOAD,
};

pub const MAX_CONNECTIONS: usize = 16;

const HEADER_LEN: usize = 20;
const MAGIC: [u8; 4] = *b"CSIP";
const VERSION: u16 = 1;
const MSG_REQUEST: u8 = 0;
const MSG_RESPONSE: u8 = 1;

const OP_DATA_PUT: u8 = 5;
const OP_DATA_GET: u8 = 6;
const OP_DATA_DELETE: u8 = 7;
const OP_DATA_LIST: u8 = 8;
/// No-op liveness probe. Answered on the connection task without touching
/// the store or the backend.
const OP_HEALTH: u8 = 9;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a graceful shutdown waits for in-flight requests. Must stay below
/// systemd's TimeoutStopSec so the unit can stop cleanly.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub socket: PathBuf,
    /// Only connections whose peer uid equals this value are served. `None`
    /// accepts any uid (used only when the operator explicitly opts out).
    pub allow_uid: Option<u32>,
    pub max_connections: usize,
}

/// Remove a stale socket left by an unclean cvstore exit (e.g. SIGKILL).
/// A socket that still accepts connections means another cvstore is alive and
/// must not be unlinked.
fn remove_stale_socket(path: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(anyhow::anyhow!("inspect socket {}: {e}", path.display())),
    };
    if !meta.file_type().is_socket() {
        anyhow::bail!("{} exists and is not a socket", path.display());
    }
    match StdUnixStream::connect(path) {
        Ok(_) => anyhow::bail!(
            "bind {}: another cvstore is already listening",
            path.display()
        ),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(anyhow::anyhow!(
                    "remove stale socket {}: {e}",
                    path.display()
                )),
            }
        }
        Err(e) => Err(anyhow::anyhow!("probe socket {}: {e}", path.display())),
    }
}

pub async fn run(store: Arc<Store>, cfg: ServerConfig) -> anyhow::Result<()> {
    remove_stale_socket(&cfg.socket)?;
    let listener = UnixListener::bind(&cfg.socket)
        .map_err(|e| anyhow::anyhow!("bind {}: {e}", cfg.socket.display()))?;
    std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o600))?;
    eprintln!(
        "cvstore: listening on {} (allow_uid={:?}, data backend ready)",
        cfg.socket.display(),
        cfg.allow_uid
    );

    let semaphore = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let (fatal_tx, mut fatal_rx) = tokio::sync::watch::channel(false);
    let mut fatal = false;
    let mut connections = tokio::task::JoinSet::new();

    loop {
        let accept = async {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| anyhow::anyhow!("acquire connection permit: {e}"))?;
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
            Ok::<_, anyhow::Error>((stream, permit))
        };
        tokio::select! {
            biased;
            _ = fatal_rx.changed() => {
                if *fatal_rx.borrow() {
                    fatal = true;
                    eprintln!("cvstore: fatal backend failure; exiting");
                    break;
                }
            }
            _ = sigterm.recv() => {
                eprintln!("cvstore: SIGTERM, draining connections");
                break;
            }
            _ = sigint.recv() => {
                eprintln!("cvstore: SIGINT, draining connections");
                break;
            }
            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                match joined {
                    Ok(()) => {}
                    Err(e) if e.is_panic() => {
                        fatal = true;
                        eprintln!("cvstore: connection task panicked; exiting: {e}");
                        break;
                    }
                    Err(e) if !e.is_cancelled() => {
                        eprintln!("cvstore: connection task failed: {e}");
                    }
                    Err(_) => {}
                }
            }
            accepted = accept => {
                match accepted {
                    Ok((stream, permit)) => {
                        let store = store.clone();
                        let allow_uid = cfg.allow_uid;
                        let fatal = fatal_tx.clone();
                        let mut shutdown = shutdown_tx.subscribe();
                        connections.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = serve_connection(
                                stream,
                                store,
                                allow_uid,
                                &mut shutdown,
                                fatal,
                            )
                            .await
                            {
                                eprintln!("cvstore: connection closed: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("cvstore: accept failed: {e}");
                        break;
                    }
                }
            }
        }
    }

    // Stop accepting, remove the published socket, then let in-flight requests
    // finish before aborting whatever is still stuck.
    drop(listener);
    let _ = std::fs::remove_file(&cfg.socket);
    let _ = shutdown_tx.send(true);
    drain_connections(&mut connections).await;
    if fatal {
        anyhow::bail!("backend panic; exiting for supervisor restart");
    }
    Ok(())
}

async fn drain_connections(connections: &mut tokio::task::JoinSet<()>) {
    if connections.is_empty() {
        return;
    }
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    loop {
        if connections.is_empty() {
            break;
        }
        match tokio::time::timeout_at(deadline, connections.join_next()).await {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => {
                eprintln!(
                    "cvstore: shutdown grace expired; aborting {} connection(s)",
                    connections.len()
                );
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                break;
            }
        }
    }
}

async fn serve_connection(
    mut stream: UnixStream,
    store: Arc<Store>,
    allow_uid: Option<u32>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    fatal: tokio::sync::watch::Sender<bool>,
) -> anyhow::Result<()> {
    let cred = stream.peer_cred()?;
    if let Some(allow) = allow_uid {
        if cred.uid() != allow {
            // No record-existence information is returned to a rejected peer.
            return Ok(());
        }
    }
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let mut raw_header = [0u8; HEADER_LEN];
        let read = tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut raw_header));
        tokio::select! {
            biased;
            // No request is in flight while waiting for a header, so shutdown
            // can close the connection immediately.
            _ = shutdown.changed() => return Ok(()),
            result = read => match result {
                Err(_) => return Ok(()),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(_)) => {}
            }
        }

        let header = match Header::decode(&raw_header) {
            Ok(header) => header,
            Err(None) => {
                // No way to answer a peer that is not speaking this protocol.
                return Ok(());
            }
            Err(Some(status)) => {
                send_error(
                    &mut stream,
                    raw_header[7],
                    u64::from_le_bytes(raw_header[8..16].try_into().expect("8 bytes")),
                    status,
                )
                .await?;
                return Ok(());
            }
        };
        if let Err(status) = header.check_request() {
            send_error(&mut stream, header.opcode, header.request_id, status).await?;
            return Ok(());
        }

        let opcode = header.opcode;
        let request_id = header.request_id;
        let mut payload = vec![0u8; header.payload_len as usize];
        match tokio::time::timeout(PAYLOAD_TIMEOUT, stream.read_exact(&mut payload)).await {
            Err(_) => return Ok(()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(_)) => {}
        }

        if opcode == OP_HEALTH {
            if payload.is_empty() {
                stream
                    .write_all(&frame(&Response::Empty(Status::Ok), opcode, request_id))
                    .await?;
                continue;
            }
            send_error(&mut stream, opcode, request_id, Status::InvalidArgument).await?;
            return Ok(());
        }

        let request = match parse_request(opcode, &payload) {
            Ok(request) => request,
            Err(ParseError::InvalidArgument) => {
                send_error(&mut stream, opcode, request_id, Status::InvalidArgument).await?;
                return Ok(());
            }
            Err(ParseError::TooLarge) => {
                send_error(&mut stream, opcode, request_id, Status::TooLarge).await?;
                return Ok(());
            }
        };

        let store = store.clone();
        let response = match tokio::task::spawn_blocking(move || store.execute(&request)).await {
            Ok(response) => response,
            Err(e) if e.is_panic() => {
                eprintln!("cvstore: backend panicked; exiting for supervisor restart: {e}");
                let _ = fatal.send(true);
                return Ok(());
            }
            Err(e) => {
                eprintln!("cvstore: store task failed: {e}");
                Response::Empty(Status::Internal)
            }
        };
        stream
            .write_all(&frame(&response, opcode, request_id))
            .await?;
    }
}

async fn send_error(
    stream: &mut UnixStream,
    opcode: u8,
    request_id: u64,
    status: Status,
) -> std::io::Result<()> {
    stream
        .write_all(&frame(&Response::Empty(status), opcode, request_id))
        .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    msg_type: u8,
    opcode: u8,
    request_id: u64,
    payload_len: u32,
}

impl Header {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&VERSION.to_le_bytes());
        out[6] = self.msg_type;
        out[7] = self.opcode;
        out[8..16].copy_from_slice(&self.request_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    /// `Ok(header)` or the status to report before closing the connection.
    /// A magic mismatch is reported as `None` (close silently). Frame-level
    /// fields that the server can answer (version, size) are checked here;
    /// `msg_type`/`opcode` are checked by [`Header::check_request`].
    fn decode(buf: &[u8; HEADER_LEN]) -> Result<Header, Option<Status>> {
        if buf[0..4] != MAGIC {
            return Err(None);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VERSION {
            return Err(Some(Status::Unsupported));
        }
        let payload_len = u32::from_le_bytes(buf[16..20].try_into().expect("4 bytes"));
        if payload_len as usize > MAX_PAYLOAD {
            return Err(Some(Status::TooLarge));
        }
        Ok(Header {
            msg_type: buf[6],
            opcode: buf[7],
            request_id: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            payload_len,
        })
    }

    fn check_request(&self) -> Result<(), Status> {
        if self.msg_type != MSG_REQUEST {
            return Err(Status::InvalidArgument);
        }
        if !matches!(
            self.opcode,
            OP_DATA_PUT | OP_DATA_GET | OP_DATA_DELETE | OP_DATA_LIST | OP_HEALTH
        ) {
            return Err(Status::Unsupported);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseError {
    InvalidArgument,
    TooLarge,
}

fn parse_request(opcode: u8, payload: &[u8]) -> Result<Request, ParseError> {
    let mut cursor = Cursor::new(payload);
    let request = match opcode {
        OP_DATA_PUT => {
            let name_len = cursor.u16()? as usize;
            if name_len > DATA_NAME_MAX {
                return Err(ParseError::InvalidArgument);
            }
            let name = cursor.take(name_len)?.to_vec();
            let content_len = cursor.u32()? as usize;
            if content_len > DATA_CONTENT_MAX {
                return Err(ParseError::TooLarge);
            }
            let content = cursor.take(content_len)?.to_vec();
            Request::DataPut { name, content }
        }
        OP_DATA_GET => {
            let name_len = cursor.u16()? as usize;
            if name_len > DATA_NAME_MAX {
                return Err(ParseError::InvalidArgument);
            }
            Request::DataGet {
                name: cursor.take(name_len)?.to_vec(),
            }
        }
        OP_DATA_DELETE => {
            let name_len = cursor.u16()? as usize;
            if name_len > DATA_NAME_MAX {
                return Err(ParseError::InvalidArgument);
            }
            Request::DataDelete {
                name: cursor.take(name_len)?.to_vec(),
            }
        }
        OP_DATA_LIST => Request::DataList,
        _ => return Err(ParseError::InvalidArgument),
    };
    cursor.finish()?;
    Ok(request)
}

fn frame(response: &Response, opcode: u8, request_id: u64) -> Vec<u8> {
    let payload = response_payload(response);
    let header = Header {
        msg_type: MSG_RESPONSE,
        opcode,
        request_id,
        payload_len: payload.len() as u32,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&payload);
    out
}

fn response_payload(response: &Response) -> Vec<u8> {
    let mut out = Vec::new();
    match response {
        Response::Empty(status) => out.extend_from_slice(&status.code().to_le_bytes()),
        Response::Content(status, content) => {
            out.extend_from_slice(&status.code().to_le_bytes());
            if *status == Status::Ok {
                out.extend_from_slice(&(content.len() as u32).to_le_bytes());
                out.extend_from_slice(content);
            }
        }
        Response::Names(status, names) => {
            out.extend_from_slice(&status.code().to_le_bytes());
            if *status == Status::Ok {
                out.extend_from_slice(&(names.len() as u32).to_le_bytes());
                for name in names {
                    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                    out.extend_from_slice(name);
                }
            }
        }
    }
    out
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        if self.buf.len() < n {
            return Err(ParseError::InvalidArgument);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ParseError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn finish(self) -> Result<(), ParseError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(ParseError::InvalidArgument)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Backend, BackendError, DeleteOutcome, StoragePath};
    use std::path::PathBuf;

    struct PanicBackend;

    impl Backend for PanicBackend {
        fn read(&self, _path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError> {
            Ok(None)
        }

        fn write(&self, _path: &StoragePath, _value: &[u8]) -> Result<(), BackendError> {
            panic!("backend panic")
        }

        fn delete(&self, _path: &StoragePath) -> Result<DeleteOutcome, BackendError> {
            Ok(DeleteOutcome::NotFound)
        }

        fn list(&self, _dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError> {
            Ok(Vec::new())
        }
    }

    fn temp_socket(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "cvstore-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir(&dir).expect("create temp dir");
        let socket = dir.join("store.sock");
        (dir, socket)
    }

    fn health_frame(request_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CSIP");
        out.extend_from_slice(&1u16.to_le_bytes());
        out.push(MSG_REQUEST);
        out.push(OP_HEALTH);
        out.extend_from_slice(&request_id.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    async fn read_status_response(
        stream: &mut UnixStream,
        expected_opcode: u8,
        expected_request_id: u64,
    ) -> Status {
        let mut header = [0u8; HEADER_LEN];
        stream
            .read_exact(&mut header)
            .await
            .expect("read response header");
        assert_eq!(&header[0..4], b"CSIP");
        assert_eq!(header[6], MSG_RESPONSE);
        assert_eq!(header[7], expected_opcode);
        assert_eq!(
            u64::from_le_bytes(header[8..16].try_into().expect("8 bytes")),
            expected_request_id
        );
        let len = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes"));
        assert_eq!(len, 2);
        let mut body = [0u8; 2];
        stream
            .read_exact(&mut body)
            .await
            .expect("read response body");
        match u16::from_le_bytes(body) {
            0 => Status::Ok,
            other => panic!("unexpected status code {other}"),
        }
    }

    fn put_frame() -> Vec<u8> {
        let name = b"k1";
        let content = b"v";
        let mut payload = Vec::new();
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name);
        payload.extend_from_slice(&(content.len() as u32).to_le_bytes());
        payload.extend_from_slice(content);

        let mut out = Vec::new();
        out.extend_from_slice(b"CSIP");
        out.extend_from_slice(&1u16.to_le_bytes());
        out.push(0); // MSG_REQUEST
        out.push(5); // OP_DATA_PUT
        out.extend_from_slice(&7u64.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn stale_socket_is_removed_before_rebind() {
        let (dir, socket) = temp_socket("stale");
        assert!(StdUnixStream::connect(&socket).is_err());
        let stale = std::os::unix::net::UnixListener::bind(&socket).expect("bind stale");
        drop(stale);
        assert!(socket.exists());
        remove_stale_socket(&socket).expect("remove stale");
        assert!(!socket.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn live_socket_is_not_removed() {
        let (dir, socket) = temp_socket("live");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind live");
        assert!(remove_stale_socket(&socket).is_err());
        assert!(socket.exists());
        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_returns_ok_without_calling_backend() {
        let (dir, socket) = temp_socket("health");
        let store = Arc::new(Store::new(Box::new(PanicBackend)));
        let cfg = ServerConfig {
            socket: socket.clone(),
            allow_uid: None,
            max_connections: 4,
        };
        let server = tokio::spawn(run(store, cfg));

        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(socket.exists(), "server did not bind");

        let mut stream = UnixStream::connect(&socket).await.expect("connect");
        stream
            .write_all(&health_frame(42))
            .await
            .expect("write health");
        assert_eq!(
            read_status_response(&mut stream, OP_HEALTH, 42).await,
            Status::Ok
        );

        // The connection remains usable for another health probe.
        stream
            .write_all(&health_frame(43))
            .await
            .expect("write second health");
        assert_eq!(
            read_status_response(&mut stream, OP_HEALTH, 43).await,
            Status::Ok
        );
        drop(stream);
        assert!(!server.is_finished(), "health must not touch the backend");
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn backend_panic_exits_server() {
        let (dir, socket) = temp_socket("panic");
        let store = Arc::new(Store::new(Box::new(PanicBackend)));
        let cfg = ServerConfig {
            socket: socket.clone(),
            allow_uid: None,
            max_connections: 4,
        };
        let server = tokio::spawn(run(store, cfg));

        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(socket.exists(), "server did not bind");

        let mut stream = UnixStream::connect(&socket).await.expect("connect");
        stream.write_all(&put_frame()).await.expect("write");

        let result = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server did not exit after panic")
            .expect("server task join");
        assert!(result.is_err(), "server must fail fast on backend panic");
        assert!(
            result.unwrap_err().to_string().contains("backend panic"),
            "unexpected error"
        );
        assert!(!socket.exists(), "socket should be removed");
        let _ = std::fs::remove_dir_all(dir);
    }
}
