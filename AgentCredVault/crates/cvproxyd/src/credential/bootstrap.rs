//! Startup-only credential seeding.
//!
//! The management plane is the runtime write path. This module adds a narrow
//! deployment input: a JSON seed file named by
//! `bootstrap_credentials_file`, read once at startup, before the runtime
//! snapshot is built.
//!
//! Semantics (v1):
//! * add missing credentials every startup; a name that already exists is
//!   skipped, so the admin remains authoritative;
//! * a seed entry may carry an explicit `fake_cred`; otherwise one is
//!   generated exactly like the management path does;
//! * only creation: the seed never updates or deletes an existing credential;
//! * a missing seed file is skipped with a warning; a present but unreadable,
//!   wrongly-permissioned, or invalid file refuses startup;
//! * the file must be a regular file owned by the daemon uid with no
//!   group/other permission bits (it contains `real_cred`).

use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

use super::model::{self, Credential, CredentialSet, CredentialType, SCHEMA_VERSION};
use super::placeholder;
use super::store_client::{credential_object, StoreClient};

const SEED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    schema_version: u32,
    credentials: Vec<SeedCredential>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedCredential {
    name: String,
    #[serde(rename = "type")]
    kind: CredentialType,
    #[serde(default = "default_actor")]
    user_id: String,
    #[serde(default = "default_actor")]
    user_name: String,
    real_cred: String,
    allowed_hosts: Vec<String>,
    #[serde(default)]
    fake_cred: Option<String>,
    #[serde(default)]
    rules: Option<Value>,
}

fn default_actor() -> String {
    "bootstrap".to_string()
}

#[derive(Debug)]
struct Plan {
    new: Vec<Credential>,
    skipped: usize,
}

/// Imports the seed file's missing credentials into `credentials` and the
/// vault. The caller builds the runtime snapshot from the updated set.
pub async fn apply_bootstrap_credentials(
    store: &StoreClient,
    credentials: &mut CredentialSet,
    path: &Path,
) -> Result<()> {
    let Some(bytes) = read_seed_file(path)? else {
        return Ok(());
    };
    let seed: SeedFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse bootstrap credentials file {}", path.display()))?;
    let plan = plan(credentials, seed)
        .with_context(|| format!("bootstrap credentials file {}", path.display()))?;

    for credential in &plan.new {
        let object = credential_object(&credential.fake_cred);
        let encoded = serde_json::to_vec_pretty(credential)
            .with_context(|| format!("encode bootstrap credential {:?}", credential.name))?;
        store
            .data_put(&object, &encoded)
            .await
            .with_context(|| format!("store bootstrap credential {:?}", credential.name))?;
        credentials.insert(credential.clone());
    }

    eprintln!(
        "cvproxyd: bootstrap credentials {}: imported {}, skipped {}",
        path.display(),
        plan.new.len(),
        plan.skipped
    );
    Ok(())
}

/// Reads and validates the file metadata. `Ok(None)` means "no seed file".
fn read_seed_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "cvproxyd: warning: bootstrap credentials file {} not found; skipping",
                path.display()
            );
            return Ok(None);
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.file_type().is_file() {
        bail!(
            "bootstrap credentials file {} is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            bail!(
                "bootstrap credentials file {} has mode {:o}; expected no group/other \
                 permission bits (0600)",
                path.display(),
                mode
            );
        }
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "bootstrap credentials file {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                euid
            );
        }
    }
    std::fs::read(path)
        .with_context(|| format!("read {}", path.display()))
        .map(Some)
}

fn plan(existing: &CredentialSet, seed: SeedFile) -> Result<Plan> {
    if seed.schema_version != SEED_SCHEMA_VERSION {
        bail!(
            "unsupported schema_version {} (want {})",
            seed.schema_version,
            SEED_SCHEMA_VERSION
        );
    }

    let mut seen_names = HashSet::new();
    let mut reserved_fake = HashSet::new();
    let mut new = Vec::new();
    let mut skipped = 0;

    for (index, entry) in seed.credentials.into_iter().enumerate() {
        let label = format!("credential #{} ({:?})", index + 1, entry.name);
        if !seen_names.insert(entry.name.clone()) {
            bail!("{label}: duplicate name in the seed file");
        }
        // The admin is authoritative: an existing name is never touched.
        if existing.name_taken(&entry.name, None) {
            skipped += 1;
            continue;
        }

        let fake_cred = match entry.fake_cred {
            Some(fake) => {
                if !placeholder::valid_key(&fake) {
                    bail!("{label}: invalid fake_cred");
                }
                if existing.contains_key(&fake) || reserved_fake.contains(&fake) {
                    bail!(
                        "{label}: fake_cred collides with an existing credential or \
                         another seed entry"
                    );
                }
                fake
            }
            None => allocate_key(existing, &reserved_fake, &label)?,
        };
        reserved_fake.insert(fake_cred.clone());

        let credential = Credential {
            schema_version: SCHEMA_VERSION,
            name: entry.name,
            kind: entry.kind,
            user_id: entry.user_id,
            user_name: entry.user_name,
            fake_cred,
            real_cred: entry.real_cred,
            allowed_hosts: entry.allowed_hosts,
            rules: entry.rules,
        };
        model::validate_credential(&credential, &credential.fake_cred)
            .with_context(|| label.clone())?;
        new.push(credential);
    }

    // Validate the result the runtime will see, not just the individual
    // entries: this catches cross-entry name/fakecred collisions too.
    let mut merged = existing.clone();
    for credential in &new {
        merged.insert(credential.clone());
    }
    merged.validate().context("merged credential set")?;

    Ok(Plan { new, skipped })
}

fn allocate_key(
    existing: &CredentialSet,
    reserved: &HashSet<String>,
    label: &str,
) -> Result<String> {
    for _ in 0..8 {
        let candidate = placeholder::generate_key();
        if !existing.contains_key(&candidate) && !reserved.contains(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("{label}: could not allocate a unique fake_cred");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> SeedFile {
        serde_json::from_str(json).expect("valid seed json")
    }

    fn credential(name: &str, fake_cred: &str) -> Credential {
        Credential {
            schema_version: SCHEMA_VERSION,
            name: name.to_string(),
            kind: CredentialType::Https,
            user_id: "alice".to_string(),
            user_name: "alice".to_string(),
            fake_cred: fake_cred.to_string(),
            real_cred: "sk-existing".to_string(),
            allowed_hosts: vec!["api.example.com".to_string()],
            rules: None,
        }
    }

    fn existing(name: &str) -> CredentialSet {
        let mut set = CredentialSet::new();
        set.insert(credential(name, &placeholder::generate_key()));
        set
    }

    #[test]
    fn adds_missing_and_skips_existing_names() {
        let existing = existing("openai-prod");
        let seed = parse(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {
                        "name": "openai-prod",
                        "type": "https",
                        "real_cred": "sk-new",
                        "allowed_hosts": ["api.openai.com"]
                    },
                    {
                        "name": "anthropic-prod",
                        "type": "https",
                        "real_cred": "sk-ant",
                        "allowed_hosts": ["api.anthropic.com"]
                    }
                ]
            }"#,
        );
        let plan = plan(&existing, seed).expect("plan");
        assert_eq!(plan.skipped, 1);
        assert_eq!(plan.new.len(), 1);
        assert_eq!(plan.new[0].name, "anthropic-prod");
        assert_eq!(plan.new[0].user_id, "bootstrap");
        assert_eq!(plan.new[0].user_name, "bootstrap");
        assert!(placeholder::valid_key(&plan.new[0].fake_cred));
    }

    #[test]
    fn rejects_duplicate_names() {
        let seed = parse(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "x", "allowed_hosts": ["a.com"]},
                    {"name": "a", "type": "https", "real_cred": "y", "allowed_hosts": ["b.com"]}
                ]
            }"#,
        );
        let err = plan(&CredentialSet::new(), seed).unwrap_err();
        assert!(err.to_string().contains("duplicate name"));
    }

    #[test]
    fn accepts_explicit_fake_cred() {
        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let seed = parse(&format!(
            r#"{{
                "schema_version": 1,
                "credentials": [
                    {{"name": "a", "type": "https", "real_cred": "x",
                      "allowed_hosts": ["a.com"], "fake_cred": "{fake}"}}
                ]
            }}"#
        ));
        let plan = plan(&CredentialSet::new(), seed).expect("plan");
        assert_eq!(plan.new[0].fake_cred, fake);
    }

    #[test]
    fn rejects_explicit_fake_cred_collision() {
        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let mut existing = CredentialSet::new();
        existing.insert(credential("other", fake));
        let seed = parse(&format!(
            r#"{{
                "schema_version": 1,
                "credentials": [
                    {{"name": "a", "type": "https", "real_cred": "x",
                      "allowed_hosts": ["a.com"], "fake_cred": "{fake}"}}
                ]
            }}"#
        ));
        let err = plan(&existing, seed).unwrap_err();
        assert!(err.to_string().contains("collides"));
    }

    #[test]
    fn rejects_bad_real_cred() {
        let seed = parse(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "bad\ncred",
                     "allowed_hosts": ["a.com"]}
                ]
            }"#,
        );
        assert!(plan(&CredentialSet::new(), seed).is_err());
    }

    #[test]
    fn rejects_non_empty_rules() {
        let seed = parse(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "x",
                     "allowed_hosts": ["a.com"], "rules": {"k": 1}}
                ]
            }"#,
        );
        assert!(plan(&CredentialSet::new(), seed).is_err());
    }

    #[test]
    fn missing_file_is_skipped() {
        let path =
            std::env::temp_dir().join(format!("cvproxyd-bootstrap-missing-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(read_seed_file(&path).expect("missing is ok").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;

        let path =
            std::env::temp_dir().join(format!("cvproxyd-bootstrap-perm-{}", std::process::id()));
        std::fs::write(&path, b"{}").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_seed_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            read_seed_file(&path).expect("0600 is ok"),
            Some(b"{}".to_vec())
        );
        let _ = std::fs::remove_file(&path);
    }
}
