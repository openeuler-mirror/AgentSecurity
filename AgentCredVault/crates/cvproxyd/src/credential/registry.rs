//! fakecred → credential lookup for the data plane.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;

use super::model::{CredentialSet, CredentialType};
use super::policy::{self, HostPattern};

#[derive(Debug)]
pub struct Entry {
    /// fakecred as presented by the agent (raw form).
    pub fake_cred: String,
    /// Real secret, loaded from the vault at startup / management-plane swap.
    pub real_cred: String,
    /// Human-readable credential name (audit).
    pub name: String,
    pub user_id: String,
    pub user_name: String,
    /// Credential scheme; the data plane must match it to the request protocol.
    pub kind: CredentialType,
    /// Parsed `allowed_hosts`.
    pub hosts: Vec<HostPattern>,
}

#[derive(Debug, Default)]
pub struct Registry {
    by_fake_cred: HashMap<String, Arc<Entry>>,
}

impl Registry {
    pub fn build(credentials: &CredentialSet) -> Result<Self> {
        let mut by_fake_cred = HashMap::new();
        for credential in credentials.values() {
            let entry = Arc::new(Entry {
                fake_cred: credential.fake_cred.clone(),
                real_cred: credential.real_cred.clone(),
                name: credential.name.clone(),
                user_id: credential.user_id.clone(),
                user_name: credential.user_name.clone(),
                kind: credential.kind,
                hosts: policy::parse_hosts(&credential.allowed_hosts)?,
            });
            by_fake_cred.insert(entry.fake_cred.clone(), entry);
        }
        Ok(Registry { by_fake_cred })
    }

    pub fn get(&self, fake_cred: &str) -> Option<&Arc<Entry>> {
        self.by_fake_cred.get(fake_cred)
    }

    pub fn len(&self) -> usize {
        self.by_fake_cred.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_fake_cred.is_empty()
    }
}
