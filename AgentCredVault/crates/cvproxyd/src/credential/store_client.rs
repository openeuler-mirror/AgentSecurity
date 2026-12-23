//! Client side of the AF_UNIX wire protocol shared with `cvstore`.
//!
//! The daemon is the vault's only client. One long-lived connection; requests
//! are serialized by a mutex, which is permitted by the protocol (per
//! connection requests are serial; at most 16 connections).
//!
//! A status error means the vault answered and the request is rejected.
//! Connection failures are handled by the client:
//! * transient send failures (backpressure/interrupted/stalled writes) are
//!   retried gently on the existing connection with short backoff;
//! * a closed socket drops the connection, immediately attempts to reconnect,
//!   and retries the request once when no byte reached the wire;
//! * if reconnect fails, the connection stays disconnected and the next
//!   caller or the 2 s store heartbeat retries the connect.
//! A closed connection is not fatal to `cvproxyd`.

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

use super::placeholder;

/// Framing constants are restated here, not imported: the three processes
/// share sockets, not crates. The values are the published wire contract.
const MAGIC: [u8; 4] = *b"CSIP";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 20;
const MAX_PAYLOAD: usize = 8 * 1024 * 1024;
const MSG_REQUEST: u8 = 0;
const MSG_RESPONSE: u8 = 1;

const OP_DATA_PUT: u8 = 5;
const OP_DATA_GET: u8 = 6;
const OP_DATA_DELETE: u8 = 7;
const OP_DATA_LIST: u8 = 8;
const OP_HEALTH: u8 = 9;

/// Storage key of one credential object: `data/<fake_cred>`.
pub fn credential_object(fake_cred: &str) -> String {
    fake_cred.to_string()
}

/// Recognizes a credential object name; anything else is not a credential.
pub fn credential_from_object(name: &str) -> Option<&str> {
    placeholder::valid_key(name).then_some(name)
}

/// Status codes of the wire protocol; values are a published contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    NotFound,
    Mismatch,
    Corrupt,
    AlreadyExists,
    InvalidArgument,
    TooLarge,
    Unavailable,
    Internal,
    Unsupported,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::NotFound => "NOT_FOUND",
            Status::Mismatch => "MISMATCH",
            Status::Corrupt => "CORRUPT",
            Status::AlreadyExists => "ALREADY_EXISTS",
            Status::InvalidArgument => "INVALID_ARGUMENT",
            Status::TooLarge => "TOO_LARGE",
            Status::Unavailable => "UNAVAILABLE",
            Status::Internal => "INTERNAL",
            Status::Unsupported => "UNSUPPORTED",
        }
    }
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_RETRY_TOTAL: Duration = Duration::from_secs(10);
const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The vault answered with a non-OK status.
    Status(Status),
    /// I/O failure or EOF: the connection cannot be reused.
    Connection(String),
    /// The peer violated the framing contract.
    Protocol(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Status(s) => write!(f, "store status {}", s.as_str()),
            StoreError::Connection(e) => write!(f, "store connection: {e}"),
            StoreError::Protocol(e) => write!(f, "store protocol: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<Status> for StoreError {
    fn from(s: Status) -> Self {
        StoreError::Status(s)
    }
}

/// Delays between gentle retries when a write fails transiently (send buffer
/// full, interrupted syscall, or a stalled send).
const TRANSIENT_SEND_RETRY_DELAYS: &[Duration] = &[
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
];

pub struct StoreClient {
    path: PathBuf,
    conn: Mutex<Option<Conn>>,
    next_id: AtomicU64,
}

struct Conn {
    stream: UnixStream,
}

impl Conn {
    fn new(stream: UnixStream) -> Conn {
        Conn { stream }
    }
}

impl StoreClient {
    pub async fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .await
            .with_context(|| format!("connect cvstore socket {}", path.display()))?;
        Ok(StoreClient {
            path: path.to_path_buf(),
            conn: Mutex::new(Some(Conn::new(stream))),
            next_id: AtomicU64::new(0),
        })
    }

    /// Startup retry window: 10 s total, 200 ms interval.
    pub async fn connect_with_retry(path: &Path, total: Duration) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + total;
        loop {
            match Self::connect(path).await {
                Ok(client) => return Ok(client),
                Err(e) => {
                    if tokio::time::Instant::now() + DEFAULT_RETRY_INTERVAL >= deadline {
                        return Err(e.context(format!(
                            "cvstore socket {} not ready after {} ms",
                            path.display(),
                            total.as_millis()
                        )));
                    }
                    tokio::time::sleep(DEFAULT_RETRY_INTERVAL).await;
                }
            }
        }
    }

    pub fn default_retry_window() -> Duration {
        DEFAULT_RETRY_TOTAL
    }

    async fn connect_conn(&self, reconnecting: bool) -> Result<Conn, StoreError> {
        match UnixStream::connect(&self.path).await {
            Ok(stream) => Ok(Conn::new(stream)),
            Err(e) => Err(StoreError::Connection(format!(
                "{} {} failed: {e}",
                if reconnecting {
                    "reconnect to"
                } else {
                    "connect to"
                },
                self.path.display()
            ))),
        }
    }

    async fn request(&self, opcode: u8, payload: Vec<u8>) -> Result<(Status, Vec<u8>), StoreError> {
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let header = RawHeader {
            msg_type: MSG_REQUEST,
            opcode,
            request_id,
            payload_len: payload.len() as u32,
        };
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(&payload);

        let mut guard = self.conn.lock().await;
        // Take the connection out of the shared slot for this request. If the
        // request future is cancelled while awaiting (for example by the
        // management connection timeout), the local connection is dropped and
        // closes its socket, leaving `self.conn` as `None`. The next request
        // reconnects instead of reading a stale response left on the old
        // stream.
        let mut conn = match guard.take() {
            Some(conn) => conn,
            None => self.connect_conn(false).await?,
        };
        // A request may be resent only when zero bytes of it reached the old
        // connection, and at most once per call. A partial write or a read
        // failure leaves the outcome uncertain, so the caller gets an error
        // and the next request uses a fresh connection.
        let mut resend_allowed = true;
        loop {
            let write_result = write_frame(&mut conn.stream, &frame).await;
            match write_result {
                Ok(()) => {
                    let read_result = read_response(&mut conn.stream, opcode, request_id).await;
                    match read_result {
                        Ok(reply) => {
                            *guard = Some(conn);
                            return Ok(reply);
                        }
                        Err(err) => {
                            drop(conn);
                            if let Ok(new_conn) = self.connect_conn(true).await {
                                *guard = Some(new_conn);
                            }
                            return Err(err);
                        }
                    }
                }
                Err(WriteFailure::Closed { written, detail }) => {
                    let can_resend = written == 0 && resend_allowed;
                    resend_allowed = false;
                    eprintln!("cvproxyd: store socket closed ({detail}); reconnecting");
                    drop(conn);
                    match self.connect_conn(true).await {
                        Ok(new_conn) => {
                            if can_resend {
                                conn = new_conn;
                                continue;
                            }
                            *guard = Some(new_conn);
                        }
                        Err(err) => {
                            if can_resend {
                                return Err(err);
                            }
                            eprintln!("cvproxyd: reconnect to store failed: {err}");
                        }
                    }
                    return Err(StoreError::Connection(if written == 0 {
                        format!("connection closed before send: {detail}")
                    } else {
                        format!("connection closed after {written} bytes: {detail}")
                    }));
                }
                Err(WriteFailure::Transient { written, detail }) => {
                    if written == 0 {
                        // The connection is still usable and the frame was not
                        // sent; leave it open for the next periodic request.
                        *guard = Some(conn);
                        return Err(StoreError::Connection(format!(
                            "write temporarily failed: {detail}"
                        )));
                    }
                    drop(conn);
                    if let Ok(new_conn) = self.connect_conn(true).await {
                        *guard = Some(new_conn);
                    }
                    return Err(StoreError::Connection(format!(
                        "write temporarily failed after {written} bytes: {detail}"
                    )));
                }
            }
        }
    }

    pub async fn data_put(&self, name: &str, content: &[u8]) -> Result<(), StoreError> {
        let mut payload = Vec::with_capacity(2 + name.len() + 4 + content.len());
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(content.len() as u32).to_le_bytes());
        payload.extend_from_slice(content);
        expect_empty(self.request(OP_DATA_PUT, payload).await?)
    }

    pub async fn data_get(&self, name: &str) -> Result<Vec<u8>, StoreError> {
        let (status, body) = self.request(OP_DATA_GET, name_payload(name)).await?;
        if status != Status::Ok {
            return Err(StoreError::Status(status));
        }
        let mut c = Cursor::new(&body);
        let out = c.bytes()?;
        c.finish()?;
        Ok(out)
    }

    pub async fn data_delete(&self, name: &str) -> Result<(), StoreError> {
        expect_empty(self.request(OP_DATA_DELETE, name_payload(name)).await?)
    }

    /// Probes the store with a no-op `HEALTH` request.
    ///
    /// The server answers on the connection task without touching the store
    /// or its backend. The round trip verifies both directions of the socket
    /// and keeps the connection alive against the server's idle timeout.
    pub async fn probe(&self) -> Result<(), StoreError> {
        expect_empty(self.request(OP_HEALTH, Vec::new()).await?)
    }

    pub async fn data_list(&self) -> Result<Vec<String>, StoreError> {
        let (status, body) = self.request(OP_DATA_LIST, Vec::new()).await?;
        if status != Status::Ok {
            return Err(StoreError::Status(status));
        }
        let mut c = Cursor::new(&body);
        let count = c.u32()? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let len = c.u16()? as usize;
            let name = c.take(len)?;
            out.push(
                String::from_utf8(name.to_vec())
                    .map_err(|_| StoreError::Protocol("data name is not UTF-8".into()))?,
            );
        }
        c.finish()?;
        Ok(out)
    }
}

/// Outcome of writing one request frame.
#[derive(Debug)]
enum WriteFailure {
    /// The connection is closed or unusable. `written` is the number of frame
    /// bytes that reached the socket before the failure.
    Closed { written: usize, detail: String },
    /// Temporary send failure after all gentle retries were exhausted.
    Transient { written: usize, detail: String },
}

fn is_transient_send_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
    ) || matches!(
        err.raw_os_error(),
        Some(code)
            if code == libc::EAGAIN
                || code == libc::EWOULDBLOCK
                || code == libc::EINTR
                || code == libc::ETIMEDOUT
                || code == libc::ENOBUFS
                || code == libc::ENOMEM
    )
}

fn transient_send_retry_delay(attempt: usize) -> Option<Duration> {
    TRANSIENT_SEND_RETRY_DELAYS.get(attempt).copied()
}

/// Writes the whole frame, retrying temporarily failed sends with short
/// backoff. A closed socket is reported separately with the byte count so the
/// caller only resends when nothing reached the wire.
async fn write_frame<W>(stream: &mut W, frame: &[u8]) -> Result<(), WriteFailure>
where
    W: AsyncWrite + Unpin,
{
    let mut written = 0usize;
    let mut transient_attempt = 0usize;
    while written < frame.len() {
        match timeout(WRITE_TIMEOUT, stream.write(&frame[written..])).await {
            Ok(Ok(n)) if n > 0 => written += n,
            Ok(Ok(_)) => {
                return Err(WriteFailure::Closed {
                    written,
                    detail: "write returned 0 bytes".to_string(),
                })
            }
            Ok(Err(e)) if is_transient_send_error(&e) => {
                match transient_send_retry_delay(transient_attempt) {
                    Some(delay) => {
                        transient_attempt += 1;
                        sleep(delay).await;
                    }
                    None => {
                        return Err(WriteFailure::Transient {
                            written,
                            detail: format!("write failed: {e}"),
                        })
                    }
                }
            }
            Ok(Err(e)) => {
                return Err(WriteFailure::Closed {
                    written,
                    detail: e.to_string(),
                })
            }
            Err(_) => match transient_send_retry_delay(transient_attempt) {
                Some(delay) => {
                    transient_attempt += 1;
                    sleep(delay).await;
                }
                None => {
                    return Err(WriteFailure::Transient {
                        written,
                        detail: format!("write timed out after {}s", WRITE_TIMEOUT.as_secs()),
                    })
                }
            },
        }
    }
    Ok(())
}

/// Reads and validates one response frame from an established connection.
async fn read_response(
    stream: &mut UnixStream,
    opcode: u8,
    request_id: u64,
) -> Result<(Status, Vec<u8>), StoreError> {
    let mut raw = [0u8; HEADER_LEN];
    timeout(RESPONSE_TIMEOUT, stream.read_exact(&mut raw))
        .await
        .map_err(|_| StoreError::Connection("response timed out".to_string()))?
        .map_err(|e| StoreError::Connection(format!("read header failed: {e}")))?;

    let header = RawHeader::decode(&raw)?;
    if header.msg_type != MSG_RESPONSE {
        return Err(StoreError::Protocol(format!(
            "msg_type {} is not a response",
            header.msg_type
        )));
    }
    if header.opcode != opcode {
        return Err(StoreError::Protocol(format!(
            "opcode echo {} != {opcode}",
            header.opcode
        )));
    }
    if header.request_id != request_id {
        return Err(StoreError::Protocol(format!(
            "request_id echo {} != {request_id}",
            header.request_id
        )));
    }
    let mut body = vec![0u8; header.payload_len as usize];
    timeout(RESPONSE_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| StoreError::Connection("response body timed out".to_string()))?
        .map_err(|e| StoreError::Connection(format!("read body failed: {e}")))?;

    if body.len() < 2 {
        return Err(StoreError::Protocol("response shorter than status".into()));
    }
    let status = status_from_code(u16::from_le_bytes([body[0], body[1]]))?;
    let rest = body[2..].to_vec();
    if status != Status::Ok && !rest.is_empty() {
        return Err(StoreError::Protocol(
            "error response carried a body".to_string(),
        ));
    }
    Ok((status, rest))
}

fn name_payload(name: &str) -> Vec<u8> {
    let mut payload = (name.len() as u16).to_le_bytes().to_vec();
    payload.extend_from_slice(name.as_bytes());
    payload
}

fn expect_empty((status, body): (Status, Vec<u8>)) -> Result<(), StoreError> {
    if !body.is_empty() {
        return Err(StoreError::Protocol("unexpected response body".into()));
    }
    if status != Status::Ok {
        return Err(StoreError::Status(status));
    }
    Ok(())
}

fn status_from_code(code: u16) -> Result<Status, StoreError> {
    Ok(match code {
        0 => Status::Ok,
        1 => Status::NotFound,
        2 => Status::Mismatch,
        3 => Status::Corrupt,
        4 => Status::AlreadyExists,
        5 => Status::InvalidArgument,
        6 => Status::TooLarge,
        7 => Status::Unavailable,
        8 => Status::Internal,
        9 => Status::Unsupported,
        other => return Err(StoreError::Protocol(format!("unknown status code {other}"))),
    })
}

struct RawHeader {
    msg_type: u8,
    opcode: u8,
    request_id: u64,
    payload_len: u32,
}

impl RawHeader {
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

    fn decode(buf: &[u8; HEADER_LEN]) -> Result<Self, StoreError> {
        if buf[0..4] != MAGIC {
            return Err(StoreError::Protocol("bad magic".to_string()));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VERSION {
            return Err(StoreError::Protocol(format!(
                "unsupported protocol version {version}"
            )));
        }
        let payload_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if payload_len as usize > MAX_PAYLOAD {
            return Err(StoreError::Protocol(
                "response payload over the frame limit".to_string(),
            ));
        }
        Ok(RawHeader {
            msg_type: buf[6],
            opcode: buf[7],
            request_id: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            payload_len,
        })
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        if self.buf.len() < n {
            return Err(StoreError::Protocol("truncated response".into()));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, StoreError> {
        let len = self.u32()? as usize;
        if len > MAX_PAYLOAD {
            return Err(StoreError::Protocol("length over frame limit".into()));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Protocol("trailing response bytes".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::net::UnixListener;
    use tokio::sync::oneshot;

    struct TempSocket {
        path: PathBuf,
    }

    impl TempSocket {
        fn new(name: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "cvproxyd-store-test-{}-{}.sock",
                std::process::id(),
                name
            ));
            let _ = std::fs::remove_file(&path);
            TempSocket { path }
        }
    }

    impl Drop for TempSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    async fn read_request(stream: &mut UnixStream) -> Option<(u8, u64)> {
        let mut raw = [0u8; HEADER_LEN];
        stream.read_exact(&mut raw).await.ok()?;
        let header = RawHeader::decode(&raw).ok()?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).await.ok()?;
        }
        Some((header.opcode, header.request_id))
    }

    async fn send_list_ok(stream: &mut UnixStream, opcode: u8, request_id: u64) {
        let mut payload = Vec::with_capacity(6);
        payload.extend_from_slice(&0u16.to_le_bytes()); // Status::Ok
        payload.extend_from_slice(&0u32.to_le_bytes()); // empty list
        let header = RawHeader {
            msg_type: MSG_RESPONSE,
            opcode,
            request_id,
            payload_len: payload.len() as u32,
        };
        stream.write_all(&header.encode()).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    }

    async fn send_empty_ok(stream: &mut UnixStream, opcode: u8, request_id: u64) {
        let payload = 0u16.to_le_bytes(); // Status::Ok only
        let header = RawHeader {
            msg_type: MSG_RESPONSE,
            opcode,
            request_id,
            payload_len: payload.len() as u32,
        };
        stream.write_all(&header.encode()).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    }

    #[test]
    fn classifies_transient_send_errors() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::TimedOut,
        ] {
            assert!(is_transient_send_error(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(!is_transient_send_error(&io::Error::from_raw_os_error(
            libc::EPIPE
        )));
        assert!(!is_transient_send_error(&io::Error::from_raw_os_error(
            libc::ECONNRESET
        )));
    }

    struct MockWriter {
        failures: Vec<Option<ErrorKind>>,
        chunk: usize,
        calls: usize,
        output: Vec<u8>,
    }

    impl AsyncWrite for MockWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let call = self.calls;
            self.calls += 1;
            let failure = self.failures.get(call).and_then(|kind| *kind);
            if let Some(kind) = failure {
                return Poll::Ready(Err(io::Error::from(kind)));
            }
            let chunk = self.chunk.max(1);
            let n = buf.len().min(chunk);
            self.output.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn transient_send_errors_are_retried_without_dropping_frame() {
        let frame = b"hello";
        let mut writer = MockWriter {
            failures: vec![None, Some(ErrorKind::WouldBlock)],
            chunk: 2,
            calls: 0,
            output: Vec::new(),
        };
        write_frame(&mut writer, frame).await.expect("frame sent");
        assert_eq!(writer.output, frame);
        // 2 bytes, WouldBlock, 2 bytes, 1 byte.
        assert_eq!(writer.calls, 4);
    }

    #[tokio::test]
    async fn closed_socket_reconnects_immediately_and_resends() {
        let sock = TempSocket::new("closed-reconnect");
        let listener = UnixListener::bind(&sock.path).unwrap();
        let (closed_tx, closed_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut stream).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);
            send_list_ok(&mut stream, opcode, request_id).await;
            drop(stream);
            closed_tx.send(()).unwrap();

            let (mut stream, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut stream).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);
            send_list_ok(&mut stream, opcode, request_id).await;
        });

        let client = StoreClient::connect(&sock.path).await.unwrap();
        let first = client.data_list().await.unwrap();
        assert!(first.is_empty());
        closed_rx.await.unwrap();

        // Next request must notice the closed socket, reconnect, and resend
        // immediately instead of waiting for an idle-close grace period.
        let second = timeout(Duration::from_secs(2), client.data_list())
            .await
            .expect("request timed out")
            .expect("request failed");
        assert!(second.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_reconnect_is_retried_by_next_request() {
        let sock = TempSocket::new("down-up");
        let listener = UnixListener::bind(&sock.path).unwrap();
        let (closed_tx, closed_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut stream).await.unwrap();
            send_list_ok(&mut stream, opcode, request_id).await;
            drop(stream);
            drop(listener);
            closed_tx.send(()).unwrap();
        });
        let client = StoreClient::connect(&sock.path).await.unwrap();
        client.data_list().await.unwrap();
        closed_rx.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_file(&sock.path);

        let err = timeout(Duration::from_secs(2), client.data_list())
            .await
            .expect("first failed request timed out")
            .unwrap_err();
        assert!(matches!(err, StoreError::Connection(_)), "{err:?}");

        let listener = UnixListener::bind(&sock.path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut stream).await.unwrap();
            send_list_ok(&mut stream, opcode, request_id).await;
        });
        let result = timeout(Duration::from_secs(2), client.data_list())
            .await
            .expect("retry timed out")
            .expect("retry failed");
        assert!(result.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_sends_health_and_reconnects_after_close() {
        let sock = TempSocket::new("probe-reconnect");
        let listener = UnixListener::bind(&sock.path).unwrap();
        let (closed_tx, closed_rx) = oneshot::channel();
        let (second_tx, second_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (first, _) = listener.accept().await.unwrap();
            drop(first);
            closed_tx.send(()).unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut second).await.unwrap();
            assert_eq!(opcode, OP_HEALTH);
            send_empty_ok(&mut second, opcode, request_id).await;
            second_tx.send(()).unwrap();
            let _ = release_rx.await;
            drop(second);
        });

        let client = StoreClient::connect(&sock.path).await.unwrap();
        closed_rx.await.unwrap();
        timeout(Duration::from_secs(2), client.probe())
            .await
            .expect("probe timed out")
            .expect("probe failed");
        second_rx.await.unwrap();
        release_tx.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_request_closes_connection_and_next_request_reconnects() {
        let sock = TempSocket::new("cancel-reconnect");
        let listener = UnixListener::bind(&sock.path).unwrap();
        let (seen_tx, seen_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut first).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);
            assert!(request_id > 0);
            seen_tx.send(()).unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut second).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);

            // Dropping the cancelled request must close its socket so the
            // server sees EOF on the abandoned connection.
            let mut buf = [0u8; 1];
            let n = first.read(&mut buf).await.unwrap();
            assert_eq!(n, 0, "cancelled request left its connection open");

            send_list_ok(&mut second, opcode, request_id).await;
        });

        let client = StoreClient::connect(&sock.path).await.unwrap();
        let mut pending = Box::pin(client.data_list());
        tokio::select! {
            result = &mut pending => panic!("request completed before cancellation: {result:?}"),
            seen = seen_rx => seen.unwrap(),
        }
        let elapsed = timeout(Duration::from_millis(50), &mut pending).await;
        assert!(elapsed.is_err(), "request should not complete");
        drop(pending);

        // The next request must reconnect cleanly, without first seeing a
        // stale response from the abandoned stream.
        let result = timeout(Duration::from_secs(2), client.data_list())
            .await
            .expect("next request timed out")
            .expect("next request failed");
        assert!(result.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_request_does_not_break_waiting_request() {
        let sock = TempSocket::new("cancel-waiter");
        let listener = UnixListener::bind(&sock.path).unwrap();
        let (seen_tx, seen_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let (opcode, _) = read_request(&mut first).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);
            seen_tx.send(()).unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            let (opcode, request_id) = read_request(&mut second).await.unwrap();
            assert_eq!(opcode, OP_DATA_LIST);
            send_list_ok(&mut second, opcode, request_id).await;
        });

        let client = std::sync::Arc::new(StoreClient::connect(&sock.path).await.unwrap());
        let mut pending = Box::pin(client.data_list());
        let waiter_client = client.clone();
        let waiter = tokio::spawn(async move {
            timeout(Duration::from_secs(2), waiter_client.data_list())
                .await
                .expect("waiter timed out")
                .expect("waiter failed")
        });
        tokio::select! {
            result = &mut pending => panic!("request completed before cancellation: {result:?}"),
            seen = seen_rx => seen.unwrap(),
        }
        let elapsed = timeout(Duration::from_millis(50), &mut pending).await;
        assert!(elapsed.is_err(), "request should not complete");
        drop(pending);

        let result = waiter.await.unwrap();
        assert!(result.is_empty());
        server.await.unwrap();
    }
}
