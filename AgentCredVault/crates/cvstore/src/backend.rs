//! Storage backend abstraction.
//!
//! This module defines the `(path, value)` contract used by `store`. Concrete
//! implementations live under `backend/`; `backend/file.rs` is the current
//! local-filesystem adapter.
//!
//! `StoragePath` is a logical path: 1–2 single-component segments, non-empty,
//! not `.`/`..`, no NUL, no `/`. Backends decide how to map it to their medium.

use std::path::PathBuf;

use anyhow::anyhow;
use serde::Deserialize;
use serde_json::Value;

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

mod file;
mod fs;
mod sdf;
pub mod sg;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootConfig {
    root: PathBuf,
}

/// Opens one backend selected by a runtime configuration.
///
/// Every backend is compiled into this binary. The `backend` string selects
/// the implementation and `backend_config` is handed to that implementation
/// unchanged; each backend owns its own schema.
pub fn get_backend(name: &str, config: Value) -> anyhow::Result<Box<dyn Backend>> {
    match name {
        "file" => {
            let cfg: RootConfig =
                serde_json::from_value(config).map_err(|e| anyhow!("backend file config: {e}"))?;
            Ok(Box::new(
                file::FileBackend::open(cfg.root).map_err(|e| anyhow!("open file backend: {e}"))?,
            ))
        }
        "sdf" => {
            let cfg: RootConfig =
                serde_json::from_value(config).map_err(|e| anyhow!("backend sdf config: {e}"))?;
            Ok(Box::new(
                sdf::SdfEncryptedBackend::open(cfg.root)
                    .map_err(|e| anyhow!("open sdf backend: {e}"))?,
            ))
        }
        "sg" => {
            let cfg: sg::SgJsonConfig =
                serde_json::from_value(config).map_err(|e| anyhow!("backend sg config: {e}"))?;
            if cfg.vault_config.get("etcd").is_none() {
                return Err(anyhow!("backend sg config requires vault_config.etcd"));
            }
            Ok(Box::new(sg::SgBackend::open(cfg.into()).map_err(|e| {
                anyhow!("open security_gateway backend: {e:?}")
            })?))
        }
        other => Err(anyhow!(
            "unknown backend {other:?}; expected file, sdf or sg"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "cvstore-backend-config-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&root).expect("create temp root");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod temp root");
        }
        root
    }

    #[test]
    fn file_backend_is_selected_from_json() {
        let root = temp_root();
        let backend =
            get_backend("file", serde_json::json!({ "root": root })).expect("open file backend");
        let path = StoragePath::new(vec![b"data".to_vec(), b"k1".to_vec()]).unwrap();
        backend.write(&path, b"value").expect("write");
        assert_eq!(backend.read(&path).expect("read"), Some(b"value".to_vec()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unknown_backend_is_rejected() {
        let err = get_backend("nope", serde_json::json!({}))
            .err()
            .expect("unknown backend must fail");
        assert!(err.to_string().contains("unknown backend"));
    }

    #[test]
    fn sg_backend_requires_its_object() {
        let err = get_backend("sg", serde_json::json!({}))
            .err()
            .expect("incomplete sg config must fail");
        assert!(err.to_string().contains("backend sg config"));
    }
}
