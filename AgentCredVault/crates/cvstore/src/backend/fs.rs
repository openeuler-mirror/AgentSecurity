//! Local-filesystem primitive shared by the plaintext and SDF backends.
//!
//! Stores each logical object as a file under `<root>/<namespace>/<name>`.
//! It knows nothing about encryption.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{BackendError, DeleteOutcome, StoragePath, MAX_VALUE};

pub(super) struct FsApi {
    root: PathBuf,
    tmp_counter: AtomicU64,
}

impl FsApi {
    /// Opens (creating if needed) the root and checks owner/mode.
    pub(super) fn open(root: impl Into<PathBuf>) -> std::io::Result<FsApi> {
        let root = root.into();
        if !root.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
        }
        let md = fs::metadata(&root)?;
        if !md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{}: not a directory", root.display()),
            ));
        }
        let euid = unsafe { libc::geteuid() };
        if md.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{}: owner uid {} is not the vault uid {}",
                    root.display(),
                    md.uid(),
                    euid
                ),
            ));
        }
        if md.mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{}: mode {:o} is group/world accessible; expected 0700",
                    root.display(),
                    md.mode() & 0o7777
                ),
            ));
        }
        Ok(FsApi {
            root,
            tmp_counter: AtomicU64::new(0),
        })
    }

    pub(super) fn read(&self, path: &StoragePath) -> Result<Option<Vec<u8>>, BackendError> {
        let file_path = self.resolve(path);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&file_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(map_io(&e)),
        };
        if file.metadata().map_err(|e| map_io(&e))?.is_dir() {
            return Err(BackendError::InvalidPath);
        }
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|e| map_io(&e))?;
        if buf.len() > MAX_VALUE {
            return Err(BackendError::TooLarge);
        }
        Ok(Some(buf))
    }

    pub(super) fn write(&self, path: &StoragePath, value: &[u8]) -> Result<(), BackendError> {
        let file_path = self.resolve(path);
        self.write_file(&file_path, value)
    }

    pub(super) fn delete(&self, path: &StoragePath) -> Result<DeleteOutcome, BackendError> {
        let file_path = self.resolve(path);
        match fs::remove_file(&file_path) {
            Ok(()) => {
                if let Some(dir) = file_path.parent() {
                    self.fsync_dir(dir)?;
                }
                Ok(DeleteOutcome::Deleted)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DeleteOutcome::NotFound),
            Err(e) => Err(map_io(&e)),
        }
    }

    pub(super) fn list(&self, dir: &StoragePath) -> Result<Vec<Vec<u8>>, BackendError> {
        let dir_path = self.namespace_dir(dir);
        let md = match fs::metadata(&dir_path) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(map_io(&e)),
        };
        if !md.is_dir() {
            return Err(BackendError::InvalidPath);
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir_path).map_err(|e| map_io(&e))?;
        for entry in entries {
            let entry = entry.map_err(|e| map_io(&e))?;
            let os = entry.file_name();
            let raw = os.as_bytes();
            if raw.first() == Some(&b'_') {
                continue;
            }
            names.push(raw.to_vec());
        }
        Ok(names)
    }

    fn resolve(&self, path: &StoragePath) -> PathBuf {
        let mut out = self.root.clone();
        for seg in path.segments() {
            out.push(OsStr::from_bytes(seg));
        }
        out
    }

    fn namespace_dir(&self, path: &StoragePath) -> PathBuf {
        let mut out = self.root.clone();
        out.push(OsStr::from_bytes(&path.segments()[0]));
        out
    }

    fn ensure_parent(&self, path: &Path) -> Result<(), BackendError> {
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| map_io(&e))?;
            }
        }
        Ok(())
    }

    fn fsync_dir(&self, dir: &Path) -> Result<(), BackendError> {
        let f = File::open(dir).map_err(|e| map_io(&e))?;
        f.sync_all().map_err(|e| map_io(&e))
    }

    fn write_file(&self, path: &Path, value: &[u8]) -> Result<(), BackendError> {
        if value.len() > MAX_VALUE {
            return Err(BackendError::TooLarge);
        }
        self.ensure_parent(path)?;
        let dir = path.parent().ok_or(BackendError::InvalidPath)?;
        let n = self.tmp_counter.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("_tmp.{}.{}", std::process::id(), n));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            file.write_all(value)?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            Ok::<(), std::io::Error>(())
        })();
        match result {
            Ok(()) => self.fsync_dir(dir),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(map_io(&e))
            }
        }
    }
}

fn map_io(err: &std::io::Error) -> BackendError {
    match err.raw_os_error() {
        Some(libc::EEXIST) => BackendError::AlreadyExists,
        Some(libc::ENOENT) => BackendError::Io,
        Some(libc::EISDIR) => BackendError::InvalidPath,
        Some(libc::ELOOP) => BackendError::Corrupt,
        _ => BackendError::Io,
    }
}
