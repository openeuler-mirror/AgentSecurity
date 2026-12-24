//! Credential domain model: the stored object schema, its invariants, and the
//! validated in-memory set used by the management plane and the runtime
//! snapshot.
//!
//! The daemon's own configuration (the CA) is deliberately not part of this
//! model; it lives in the config module's `daemon` submodule.

use std::collections::{BTreeMap, HashSet};

use anyhow::{bail, Context, Result};
use hyper::header::HeaderValue;
use serde::{Deserialize, Serialize};

use super::placeholder;
use super::policy;

/// Version of one stored credential object.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialType {
    Https,
    Http,
}

impl CredentialType {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialType::Https => "https",
            CredentialType::Http => "http",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub schema_version: u32,
    /// Human-readable name; required, globally unique and mutable.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: CredentialType,
    /// User id from the management identity; audit only.
    pub user_id: String,
    /// User name from the management identity; audit only.
    pub user_name: String,
    /// The fakecred itself: storage key and API identifier. Immutable.
    pub fake_cred: String,
    /// Real secret, inline in this object.
    pub real_cred: String,
    /// Host-only allowlist: domains or IP literals, no port or wildcard.
    pub allowed_hosts: Vec<String>,
    /// `null` or omitted means no operation-level restriction; V1 rejects a
    /// non-empty value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<serde_json::Value>,
}

/// `[A-Za-z0-9._-]`, 1–`max` characters, first character alphanumeric.
pub fn valid_ident(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `[a-z0-9_-]`, 1–128 characters.
pub fn valid_user_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Parses one stored credential object: version gate, JSON, then semantics.
/// `object_id` is the storage key (`data/<fake_cred>`).
pub fn parse_credential(bytes: &[u8], object_id: &str) -> Result<Credential> {
    let label = format!("data/{object_id}");
    let probe: VersionProbe =
        serde_json::from_slice(bytes).with_context(|| format!("parse {label}"))?;
    if probe.schema_version != SCHEMA_VERSION {
        bail!(
            "credential {object_id}: unsupported schema_version {} \
             (old storage format; rebuild the vault)",
            probe.schema_version
        );
    }
    let credential: Credential =
        serde_json::from_slice(bytes).with_context(|| format!("parse {label}"))?;
    validate_credential(&credential, object_id)?;
    Ok(credential)
}

pub fn validate_credential(c: &Credential, object_id: &str) -> Result<()> {
    let ctx = || format!("credential {object_id}");
    if c.schema_version != SCHEMA_VERSION {
        bail!(
            "{}: unsupported schema_version {} (old storage format; rebuild the vault)",
            ctx(),
            c.schema_version
        );
    }
    if !valid_ident(&c.name, 64) {
        bail!("{}: invalid name", ctx());
    }
    if !valid_user_field(&c.user_id) {
        bail!("{}: invalid user_id", ctx());
    }
    if !valid_user_field(&c.user_name) {
        bail!("{}: invalid user_name", ctx());
    }
    if !placeholder::valid_key(&c.fake_cred) {
        bail!("{}: invalid fake_cred", ctx());
    }
    if c.fake_cred != object_id {
        bail!(
            "data/{object_id}: fake_cred {:?} does not match the object key",
            c.fake_cred
        );
    }
    validate_real_cred(&c.real_cred).with_context(ctx)?;
    if c.real_cred == c.fake_cred {
        bail!("{}: real_cred must differ from fake_cred", ctx());
    }

    // Keep this exhaustive so a future scheme cannot bypass validation.
    match c.kind {
        CredentialType::Https | CredentialType::Http => {}
    }
    if c.allowed_hosts.is_empty() {
        bail!("{}: allowed_hosts must not be empty", ctx());
    }
    policy::parse_hosts(&c.allowed_hosts).with_context(ctx)?;
    if non_empty_rules(&c.rules) {
        bail!("{}: rules are not implemented in v1", ctx());
    }
    Ok(())
}

/// The real value is written into an HTTP header on every request, so it must
/// be a single valid header value.
pub fn validate_real_cred(secret: &str) -> Result<()> {
    if secret.is_empty() {
        bail!("real_cred is empty");
    }
    if secret.contains('\0') {
        bail!("real_cred contains NUL");
    }
    if HeaderValue::from_bytes(secret.as_bytes()).is_err() {
        bail!("real_cred contains characters that cannot appear in an HTTP header value");
    }
    if secret.chars().count() > 1024 {
        bail!("real_cred is over 1024 characters");
    }
    if secret.len() > 4096 {
        bail!("real_cred is over 4096 bytes");
    }
    Ok(())
}

fn non_empty_rules(rules: &Option<serde_json::Value>) -> bool {
    rules.as_ref().is_some_and(|r| match r {
        serde_json::Value::Null => false,
        serde_json::Value::Object(o) => !o.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        _ => true,
    })
}

#[derive(Debug, Deserialize)]
struct VersionProbe {
    #[serde(default)]
    schema_version: u32,
}

/// A validated set of credentials keyed by fakecred.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialSet {
    credentials: BTreeMap<String, Credential>,
}

impl CredentialSet {
    pub fn new() -> CredentialSet {
        CredentialSet::default()
    }

    /// Cross-object invariants: each credential is valid, names are unique and
    /// fakecreds are unique.
    pub fn validate(&self) -> Result<()> {
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        for (id, credential) in &self.credentials {
            validate_credential(credential, id)?;
            if !names.insert(credential.name.as_str()) {
                bail!("duplicate credential name {:?} ({id})", credential.name);
            }
            if !keys.insert(credential.fake_cred.as_str()) {
                bail!(
                    "fake_cred {} appears in more than one credential ({id})",
                    credential.fake_cred
                );
            }
            // `real_cred` is not an index key, so duplicates do not create
            // lookup ambiguity.
        }
        Ok(())
    }

    pub fn get(&self, fake_cred: &str) -> Option<&Credential> {
        self.credentials.get(fake_cred)
    }

    pub fn contains_key(&self, fake_cred: &str) -> bool {
        self.credentials.contains_key(fake_cred)
    }

    pub fn values(&self) -> impl Iterator<Item = &Credential> {
        self.credentials.values()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Credential)> {
        self.credentials.iter()
    }

    pub fn len(&self) -> usize {
        self.credentials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    /// Name uniqueness check used by add/update before the full set check.
    pub fn name_taken(&self, name: &str, except_fake_cred: Option<&str>) -> bool {
        self.credentials
            .values()
            .any(|c| c.name == name && except_fake_cred.is_none_or(|key| c.fake_cred != key))
    }

    pub fn insert(&mut self, credential: Credential) {
        self.credentials
            .insert(credential.fake_cred.clone(), credential);
    }

    pub fn remove(&mut self, fake_cred: &str) -> Option<Credential> {
        self.credentials.remove(fake_cred)
    }

    pub fn as_map(&self) -> &BTreeMap<String, Credential> {
        &self.credentials
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE: &str = "fcred-0123456789abcdef0123456789abcdef";

    fn credential(fake: &str, real: &str) -> Credential {
        Credential {
            schema_version: SCHEMA_VERSION,
            name: "test-cred".to_string(),
            kind: CredentialType::Https,
            user_id: "alice".to_string(),
            user_name: "alice".to_string(),
            fake_cred: fake.to_string(),
            real_cred: real.to_string(),
            allowed_hosts: vec!["api.example.com".to_string()],
            rules: None,
        }
    }

    #[test]
    fn rejects_real_cred_equal_to_fake_cred() {
        let credential = credential(FAKE, FAKE);
        let err = validate_credential(&credential, FAKE).unwrap_err();
        assert!(
            err.to_string().contains("real_cred must differ from fake_cred"),
            "{err:#}"
        );
    }

    #[test]
    fn accepts_distinct_real_and_fake_cred() {
        let credential = credential(FAKE, "sk-secret");
        validate_credential(&credential, FAKE).expect("distinct values are valid");
    }
}
