//! Seed-file parsing and planning shared by `cvproxyd` startup import and
//! `cvctl credential import`.
//!
//! The seed file is a deployment input containing `real_cred` values. Both
//! callers enforce the same file permissions, schema, duplicate-name and
//! add-missing rules through this module.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

pub const SEED_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted seed file size. Credentials are small objects; this bounds
/// memory use while allowing a large number of entries.
pub const MAX_SEED_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedFile {
    pub schema_version: u32,
    pub credentials: Vec<SeedCredential>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedCredential {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "default_actor")]
    pub user_id: String,
    #[serde(default = "default_actor")]
    pub user_name: String,
    pub real_cred: String,
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub fake_cred: Option<String>,
    #[serde(default)]
    pub rules: Option<Value>,
}

fn default_actor() -> String {
    "bootstrap".to_string()
}

/// Parses a seed file and checks its schema version.
pub fn parse(bytes: &[u8]) -> Result<SeedFile> {
    let seed: SeedFile = serde_json::from_slice(bytes).context("parse seed file")?;
    if seed.schema_version != SEED_SCHEMA_VERSION {
        bail!(
            "unsupported schema_version {} (want {})",
            seed.schema_version,
            SEED_SCHEMA_VERSION
        );
    }
    Ok(seed)
}

/// Reads a seed file through one open descriptor.
///
/// `Ok(None)` means the file does not exist; callers decide whether that is a
/// warning (startup import) or an error (explicit CLI import). A symlink,
/// non-regular file, wrong owner or group/other permission bits are errors.
pub fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("seed file {} is not a regular file", path.display());
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!(
            "seed file {} has mode {:o}; expected no group/other \
             permission bits (0600)",
            path.display(),
            mode
        );
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        bail!(
            "seed file {} is owned by uid {}, expected {}",
            path.display(),
            meta.uid(),
            euid
        );
    }
    if meta.len() > MAX_SEED_FILE_BYTES {
        bail!(
            "seed file {} is {} bytes; maximum is {} bytes",
            path.display(),
            meta.len(),
            MAX_SEED_FILE_BYTES
        );
    }
    let mut bytes = Vec::new();
    // The file can grow after the metadata check; cap the read as well.
    file.take(MAX_SEED_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > MAX_SEED_FILE_BYTES {
        bail!(
            "seed file {} exceeds {} bytes",
            path.display(),
            MAX_SEED_FILE_BYTES
        );
    }
    Ok(Some(bytes))
}

/// Entries to import and names skipped because they already exist.
#[derive(Debug)]
pub struct Plan {
    pub to_import: Vec<SeedCredential>,
    pub skipped: Vec<String>,
    /// Labels of entries whose explicit `fake_cred` was dropped.
    pub ignored_fake_creds: Vec<String>,
}

/// Applies the add-missing rules shared by both callers: duplicate names are a
/// hard error, an existing name is skipped, and `ignore_fake_cred` drops any
/// explicit key so the daemon can allocate a new one.
pub fn plan(
    seed: SeedFile,
    existing_names: &HashSet<String>,
    ignore_fake_cred: bool,
) -> Result<Plan> {
    let mut seen_names = HashSet::new();
    let mut to_import = Vec::new();
    let mut skipped = Vec::new();
    let mut ignored_fake_creds = Vec::new();

    for (index, mut entry) in seed.credentials.into_iter().enumerate() {
        let label = format!("credential #{} ({:?})", index + 1, entry.name);
        if !seen_names.insert(entry.name.clone()) {
            bail!("{label}: duplicate name in the seed file");
        }
        if existing_names.contains(&entry.name) {
            skipped.push(entry.name);
            continue;
        }
        if ignore_fake_cred {
            if let Some(fake) = entry.fake_cred.take() {
                ignored_fake_creds.push(format!("{label}: {fake}"));
            }
        }
        to_import.push(entry);
    }

    Ok(Plan {
        to_import,
        skipped,
        ignored_fake_creds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn seed(json: &str) -> SeedFile {
        parse(json.as_bytes()).expect("valid seed")
    }

    fn unique(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "credential-seed-{tag}-{}-{stamp}",
            std::process::id()
        ))
    }

    #[test]
    fn parse_rejects_unknown_version_and_fields() {
        assert!(parse(br#"{"schema_version": 2, "credentials": []}"#).is_err());
        assert!(parse(br#"{"schema_version": 1, "credentials": [], "extra": 1}"#).is_err());
    }

    #[test]
    fn plan_skips_existing_and_rejects_duplicates() {
        let first_seed = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "existing", "type": "https", "real_cred": "x",
                     "allowed_hosts": ["a.com"]},
                    {"name": "fresh", "type": "https", "real_cred": "y",
                     "allowed_hosts": ["b.com"]}
                ]
            }"#,
        );
        let existing = HashSet::from(["existing".to_string()]);
        let plan = plan(first_seed, &existing, false).expect("plan");
        assert_eq!(plan.skipped, ["existing"]);
        assert_eq!(plan.to_import.len(), 1);
        assert_eq!(plan.to_import[0].user_id, "bootstrap");

        let duplicate = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "x", "allowed_hosts": ["a.com"]},
                    {"name": "a", "type": "https", "real_cred": "y", "allowed_hosts": ["b.com"]}
                ]
            }"#,
        );
        assert!(plan_duplicate(duplicate));
    }

    fn plan_duplicate(seed: SeedFile) -> bool {
        plan(seed, &HashSet::new(), false).is_err()
    }

    #[test]
    fn plan_can_ignore_explicit_fake_cred() {
        let json = r#"{
            "schema_version": 1,
            "credentials": [
                {"name": "a", "type": "https", "real_cred": "x",
                 "allowed_hosts": ["a.com"],
                 "fake_cred": "fcred-0123456789abcdef0123456789abcdef"}
            ]
        }"#;
        let kept = plan(seed(json), &HashSet::new(), false).expect("kept");
        assert!(kept.to_import[0].fake_cred.is_some());
        assert!(kept.ignored_fake_creds.is_empty());

        let ignored = plan(seed(json), &HashSet::new(), true).expect("ignored");
        assert!(ignored.to_import[0].fake_cred.is_none());
        assert_eq!(ignored.ignored_fake_creds.len(), 1);
    }

    #[test]
    fn read_file_checks_permissions_and_type() {
        let path = unique("perm");
        std::fs::write(&path, b"{}").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(read_file(&path).expect("0600"), Some(b"{}".to_vec()));
        let _ = std::fs::remove_file(&path);

        let missing = unique("missing");
        assert!(read_file(&missing).expect("missing is ok").is_none());

        let dir = unique("dir");
        std::fs::create_dir(&dir).expect("create dir");
        assert!(read_file(&dir).is_err());
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn read_file_rejects_symlink() {
        let target = unique("link-target");
        let link = unique("link");
        std::fs::write(&target, b"{}").expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(read_file(&link).is_err());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn read_file_rejects_oversized_seed() {
        let path = unique("oversized");
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(MAX_SEED_FILE_BYTES + 1).expect("set_len");
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let err = read_file(&path).unwrap_err();
        assert!(err.to_string().contains("maximum is"), "{err:#}");
        let _ = std::fs::remove_file(&path);
    }
}
