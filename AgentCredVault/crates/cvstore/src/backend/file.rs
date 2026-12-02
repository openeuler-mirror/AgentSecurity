//! Plaintext local-filesystem backend.

use std::path::PathBuf;

use super::fs::FsApi;
use super::{Backend, BackendError, DeleteOutcome, StoragePath};

pub struct FileBackend {
    fs: FsApi,
}

impl FileBackend {
    pub fn open(root: impl Into<PathBuf>) -> std::io::Result<FileBackend> {
        Ok(FileBackend {
            fs: FsApi::open(root)?,
        })
    }
}

impl Backend for FileBackend {
    fn read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError> {
        self.fs.read(path)
    }

    fn write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError> {
        self.fs.write(path, value)
    }

    fn delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError> {
        self.fs.delete(path)
    }

    fn list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError> {
        self.fs.list(dir)
    }
}
