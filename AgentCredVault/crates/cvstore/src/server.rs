//! AF_UNIX server and CSIP wire codec: accept loop, `SO_PEERCRED` gate,
//! framing, request parsing, response encoding and dispatch.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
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

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub socket: PathBuf,
    /// Only connections whose peer uid equals this value are served. `None`
    /// accepts any uid (used only when the operator explicitly opts out).
    pub allow_uid: Option<u32>,
    pub max_connections: usize,
}

pub async fn run(store: Arc<Store>, cfg: ServerConfig) -> anyhow::Result<()> {
    let listener = UnixListener::bind(&cfg.socket).map_err(|e| {
        anyhow::anyhow!(
            "bind {}: {e} (another cvstore may be running; the socket is removed by systemd \
             RuntimeDirectory on stop)",
            cfg.socket.display()
        )
    })?;
    std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o660))?;
    eprintln!(
        "cvstore: listening on {} (allow_uid={:?}, data backend ready)",
        cfg.socket.display(),
        cfg.allow_uid
    );

    let semaphore = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    loop {
        let permit = semaphore.clone().acquire_owned().await?;
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let store = store.clone();
                let allow_uid = cfg.allow_uid;
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = serve_connection(stream, store, allow_uid).await {
                        eprintln!("cvstore: connection closed: {e}");
                    }
                });
            }
            _ = sigterm.recv() => {
                eprintln!("cvstore: SIGTERM, stopping accept loop");
                break;
            }
            _ = sigint.recv() => {
                eprintln!("cvstore: SIGINT, stopping accept loop");
                break;
            }
        }
    }
    let _ = std::fs::remove_file(&cfg.socket);
    Ok(())
}

async fn serve_connection(
    mut stream: UnixStream,
    store: Arc<Store>,
    allow_uid: Option<u32>,
) -> anyhow::Result<()> {
    let cred = stream.peer_cred()?;
    if let Some(allow) = allow_uid {
        if cred.uid() != allow {
            // No record-existence information is returned to a rejected peer.
            return Ok(());
        }
    }
    loop {
        let mut raw_header = [0u8; HEADER_LEN];
        match tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut raw_header)).await {
            Err(_) => return Ok(()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(_)) => {}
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
        let response = tokio::task::spawn_blocking(move || store.execute(&request))
            .await
            .unwrap_or(Response::Empty(Status::Internal));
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
            OP_DATA_PUT | OP_DATA_GET | OP_DATA_DELETE | OP_DATA_LIST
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
