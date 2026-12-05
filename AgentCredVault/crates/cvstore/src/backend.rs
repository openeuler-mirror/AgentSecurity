//! Storage backend abstraction.
//!
//! This module defines the `(path, value)` contract used by `store`. Concrete
//! implementations live under `backend/`; `backend/file.rs` is the current
//! local-filesystem adapter.
//!
//! `StoragePath` is a logical path: 1–2 single-component segments, non-empty,
//! not `.`/`..`, no NUL, no `/`. Backends decide how to map it to their medium.

#[cfg(any(feature = "backend-file", feature = "backend-sdf"))]
use std::path::PathBuf;

pub const MAX_VALUE: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    InvalidPath,
    AlreadyExists,
    Corrupt,
    TooLarge,
    Unsupported,
    Io,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePath(Vec<Vec<u8>>);

impl StoragePath {
    /// v1 uses one segment for a namespace directory and two for an object;
    /// deeper paths are not part of the contract yet.
    pub fn new(segments: Vec<Vec<u8>>) -> Result<StoragePath, BackendError> {
        if segments.is_empty() || segments.len() > 2 {
            return Err(BackendError::InvalidPath);
        }
        for seg in &segments {
            if seg.is_empty()
                || seg == b"."
                || seg == b".."
                || seg.contains(&0)
                || seg.contains(&b'/')
            {
                return Err(BackendError::InvalidPath);
            }
        }
        Ok(StoragePath(segments))
    }

    pub fn segments(&self) -> &[Vec<u8>] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    NotFound,
}

/// Storage backend contract.
///
/// Implementations must serialize writes per logical path; the current
/// `Store` additionally serializes all writes with a global lock.
pub trait Backend: Send + Sync {
    fn read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError>;
    fn write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError>;
    fn delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError>;
    fn list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError>;
}

mod fs;

#[cfg(all(
    feature = "backend-file",
    not(any(feature = "backend-sdf", feature = "backend-sg"))
))]
mod file;
#[cfg(all(
    feature = "backend-sdf",
    not(any(feature = "backend-file", feature = "backend-sg"))
))]
mod sdf;
#[cfg(all(
    feature = "backend-sdf",
    not(any(feature = "backend-file", feature = "backend-sg"))
))]
mod sdf_encrypted;
#[cfg(all(
    feature = "backend-sg",
    not(any(feature = "backend-file", feature = "backend-sdf"))
))]
pub mod sg;

/// Opens the storage backend selected at compile time.
///
/// The concrete implementation is deliberately hidden: callers only receive
/// the `Backend` contract and must not depend on whether it is local files,
/// memory, object storage, or something else.
#[cfg(all(
    feature = "backend-file",
    not(any(feature = "backend-sdf", feature = "backend-sg"))
))]
pub fn get_backend(root: impl Into<PathBuf>) -> std::io::Result<Box<dyn Backend>> {
    Ok(Box::new(file::FileBackend::open(root)?))
}

#[cfg(all(
    feature = "backend-sdf",
    not(any(feature = "backend-file", feature = "backend-sg"))
))]
pub fn get_backend(root: impl Into<PathBuf>) -> std::io::Result<Box<dyn Backend>> {
    Ok(Box::new(sdf_encrypted::SdfEncryptedBackend::open(root)?))
}

#[cfg(all(
    feature = "backend-sg",
    not(any(feature = "backend-file", feature = "backend-sdf"))
))]
pub fn get_sg_backend(cfg: sg::SgConfig) -> Result<Box<dyn Backend>, BackendError> {
    Ok(Box::new(sg::SgBackend::open(cfg)?))
}

#[cfg(any(
    all(feature = "backend-file", feature = "backend-sdf"),
    all(feature = "backend-file", feature = "backend-sg"),
    all(feature = "backend-sdf", feature = "backend-sg"),
))]
compile_error!("select only one storage backend feature");

#[cfg(not(any(
    feature = "backend-file",
    feature = "backend-sdf",
    feature = "backend-sg"
)))]
compile_error!("select a storage backend feature, e.g. --features backend-file");
