//! Front end: logical operations, validation, release condition and backend
//! error mapping.
//!
//! Only the `data` namespace remains. Real credential values live inline in
//! `data/keystore.<binding>` objects written by the proxy; the vault stores no
//! credential records of its own.

use std::sync::Mutex;

use crate::backend::{Backend, BackendError, DeleteOutcome, StoragePath};

const NAMESPACE_DATA: &[u8] = b"data";

/// Maximum request/response payload accepted by the CSIP protocol.
pub const MAX_PAYLOAD: usize = 8 * 1024 * 1024;

pub const DATA_NAME_MAX: usize = 128;
pub const DATA_CONTENT_MAX: usize = 4 * 1024 * 1024;

/// `data` name: 1–128 printable ASCII bytes, no `/` or `\`, not `.` / `..`,
/// no leading/trailing space, not starting with `_` (reserved).
pub fn validate_data_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > DATA_NAME_MAX {
        return false;
    }
    if name.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        return false;
    }
    if name.contains(&b'/') || name.contains(&b'\\') {
        return false;
    }
    if name == b"." || name == b".." {
        return false;
    }
    if name.first() == Some(&b' ') || name.last() == Some(&b' ') {
        return false;
    }
    if name.first() == Some(&b'_') {
        return false;
    }
    true
}

pub fn validate_data_content(content: &[u8]) -> bool {
    content.len() <= DATA_CONTENT_MAX
}

/// Logical operation result. Values are the published CSIP contract; never
/// renumber them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Status {
    Ok = 0,
    NotFound = 1,
    Mismatch = 2,
    Corrupt = 3,
    AlreadyExists = 4,
    InvalidArgument = 5,
    TooLarge = 6,
    Unavailable = 7,
    Internal = 8,
    Unsupported = 9,
}

impl Status {
    pub fn code(self) -> u16 {
        self as u16
    }
}

/// Logical request after wire decoding.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    DataPut { name: Vec<u8>, content: Vec<u8> },
    DataGet { name: Vec<u8> },
    DataDelete { name: Vec<u8> },
    DataList,
}

/// Logical response before wire encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// put / delete
    Empty(Status),
    Content(Status, Vec<u8>),
    Names(Status, Vec<Vec<u8>>),
}

pub struct Store {
    backend: Box<dyn Backend>,
    /// v1 serializes writes globally. The contract requires per-path
    /// serialization; a single lock is strictly stronger and simpler while the
    /// object count is small.
    write_lock: Mutex<()>,
}

impl Store {
    pub fn new(backend: Box<dyn Backend>) -> Store {
        Store {
            backend,
            write_lock: Mutex::new(()),
        }
    }

    pub fn execute(&self, req: &Request) -> Response {
        match req {
            Request::DataPut { name, content } => Response::Empty(self.data_put(name, content)),
            Request::DataGet { name } => match self.data_get(name) {
                Ok(content) => Response::Content(Status::Ok, content),
                Err(s) => Response::Content(s, Vec::new()),
            },
            Request::DataDelete { name } => Response::Empty(self.data_delete(name)),
            Request::DataList => match self.data_list() {
                Ok(names) => Response::Names(Status::Ok, names),
                Err(s) => Response::Names(s, Vec::new()),
            },
        }
    }

    fn data_path(name: &[u8]) -> StoragePath {
        StoragePath::new(vec![NAMESPACE_DATA.to_vec(), name.to_vec()]).expect("valid path")
    }

    fn namespace(name: &[u8]) -> StoragePath {
        StoragePath::new(vec![name.to_vec()]).expect("valid path")
    }

    fn map_write(&self, path: &StoragePath, value: &[u8]) -> Status {
        match self.backend.write(path, value) {
            Ok(()) => Status::Ok,
            Err(e) => map_backend_error(e),
        }
    }

    fn data_put(&self, name: &[u8], content: &[u8]) -> Status {
        if !validate_data_name(name) {
            return Status::InvalidArgument;
        }
        if !validate_data_content(content) {
            return Status::TooLarge;
        }
        let path = Self::data_path(name);
        let _guard = self.write_lock.lock().expect("write lock");
        self.map_write(&path, content)
    }

    fn data_get(&self, name: &[u8]) -> Result<Vec<u8>, Status> {
        if !validate_data_name(name) {
            return Err(Status::InvalidArgument);
        }
        match self.backend.read(&Self::data_path(name)) {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err(Status::NotFound),
            Err(e) => Err(map_backend_error(e)),
        }
    }

    fn data_delete(&self, name: &[u8]) -> Status {
        if !validate_data_name(name) {
            return Status::InvalidArgument;
        }
        let _guard = self.write_lock.lock().expect("write lock");
        match self.backend.delete(&Self::data_path(name)) {
            Ok(DeleteOutcome::Deleted) => Status::Ok,
            Ok(DeleteOutcome::NotFound) => Status::NotFound,
            Err(e) => map_backend_error(e),
        }
    }

    fn data_list(&self) -> Result<Vec<Vec<u8>>, Status> {
        let names = self
            .backend
            .list(&Self::namespace(NAMESPACE_DATA))
            .map_err(map_backend_error)?;
        let mut size = 2usize + 4;
        let mut out = Vec::new();
        for name in names {
            // `_`-prefixed names are reserved for the vault itself.
            if name.first() == Some(&b'_') {
                continue;
            }
            if !validate_data_name(&name) {
                return Err(Status::Corrupt);
            }
            size += 2 + name.len();
            if size > MAX_PAYLOAD {
                return Err(Status::TooLarge);
            }
            out.push(name);
        }
        Ok(out)
    }
}

fn map_backend_error(err: BackendError) -> Status {
    match err {
        BackendError::InvalidPath => Status::Internal,
        BackendError::AlreadyExists => Status::AlreadyExists,
        BackendError::Corrupt => Status::Corrupt,
        BackendError::TooLarge => Status::TooLarge,
        BackendError::Unsupported => Status::Unsupported,
        BackendError::Io => Status::Unavailable,
        BackendError::Internal => Status::Internal,
    }
}
