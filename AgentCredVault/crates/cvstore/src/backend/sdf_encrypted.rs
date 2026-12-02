//! SDF-encrypted local filesystem backend.
//!
//! Object values are SM4-CBC encrypted with a per-write DEK, HMAC-SM3
//! authenticated, and stored as a JSON `SDFE` container through `FsApi`.

use std::io;
use std::path::PathBuf;

use super::fs::FsApi;
use super::sdf::{ask_kek_index, ask_password, SdfProvider};
use super::{Backend, BackendError, DeleteOutcome, StoragePath};

pub struct SdfEncryptedBackend {
    fs: FsApi,
    sdf: SdfProvider,
}

impl SdfEncryptedBackend {
    pub fn open(root: impl Into<PathBuf>) -> io::Result<SdfEncryptedBackend> {
        let fs = FsApi::open(root)?;
        let kek_index = ask_kek_index()?;
        let password = ask_password()?;
        let sdf = SdfProvider::new(kek_index, password)?;
        sdf.check_access()
            .map_err(|e| io::Error::other(format!("SDF KEK access failed: {e:?}")))?;
        Ok(SdfEncryptedBackend { fs, sdf })
    }
}

impl Backend for SdfEncryptedBackend {
    fn read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError> {
        let Some(payload) = self.fs.read(path)? else {
            return Ok(None);
        };
        self.sdf.open_object(&payload).map(Some)
    }

    fn write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError> {
        let payload = self.sdf.seal(value)?;
        self.fs.write(path, &payload)
    }

    fn delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError> {
        self.fs.delete(path)
    }

    fn list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError> {
        self.fs.list(dir)
    }
}
