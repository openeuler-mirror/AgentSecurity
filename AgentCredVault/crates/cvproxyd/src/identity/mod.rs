//! Local sandbox IP -> user identity resolution for data-plane user isolation.
//!
//! The resolver only reads node-local state:
//! * jiuwenbox Unix-socket API / local state+policy files for Agent sandboxes;
//! * sandboxd OCI bundles for tool sandboxes.
//!
//! `cvproxyd` captures only local sandbox traffic (`jwbH+` / `sandbox0`), so
//! identity lookup never needs the master node, Registry or ADX coordinator.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

mod jiuwenbox;
mod sandboxd;

pub const DEFAULT_JIUWENBOX_SOCKET: &str = "/run/jiuwenbox/jiuwenbox.sock";
pub const DEFAULT_JIUWENBOX_STATE_DIR: &str = "/root/.jiuwenbox/sandboxes";
pub const DEFAULT_JIUWENBOX_POLICY_DIR: &str = "/root/.jiuwenbox/policies";
pub const DEFAULT_SANDBOXD_CONTAINERS_ROOT: &str = "/var/lib/agentos-sandboxd/root/containers";

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const CACHE_TTL: Duration = Duration::from_secs(15);
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxRuntime {
    Supervisor,
    Runsc,
}

impl SandboxRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxRuntime::Supervisor => "supervisor",
            SandboxRuntime::Runsc => "runsc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySource {
    JiuwenboxApi,
    JiuwenboxFile,
    SandboxdBundle,
}

impl IdentitySource {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentitySource::JiuwenboxApi => "jiuwenbox-api",
            IdentitySource::JiuwenboxFile => "jiuwenbox-file",
            IdentitySource::SandboxdBundle => "sandboxd-bundle",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxIdentity {
    pub user_name: String,
    pub runtime: SandboxRuntime,
    pub environment_id: Option<String>,
    pub source: IdentitySource,
}

/// Connection-level identity state passed to the transparent data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxIdentityState {
    /// User isolation is disabled (`user_isolation = false`).
    Disabled,
    /// User isolation is enabled, but the peer could not be mapped to a user.
    Unknown,
    /// User isolation is enabled and the peer was resolved.
    Resolved(SandboxIdentity),
}

impl SandboxIdentityState {
    pub fn from_lookup(
        resolver: Option<&dyn SandboxIdentityLookup>,
        peer_ip: IpAddr,
    ) -> SandboxIdentityState {
        match resolver {
            None => SandboxIdentityState::Disabled,
            Some(resolver) => match resolver.lookup(peer_ip) {
                Some(identity) => SandboxIdentityState::Resolved(identity),
                None => SandboxIdentityState::Unknown,
            },
        }
    }

    /// Returns audit fields: sandbox_user, sandbox_runtime, sandbox_environment,
    /// identity_source.
    pub fn audit_fields(&self) -> (&str, &str, &str, &str) {
        match self {
            SandboxIdentityState::Disabled => ("-", "-", "-", "disabled"),
            SandboxIdentityState::Unknown => ("-", "-", "-", "unknown"),
            SandboxIdentityState::Resolved(identity) => (
                identity.user_name.as_str(),
                identity.runtime.as_str(),
                identity.environment_id.as_deref().unwrap_or("-"),
                identity.source.as_str(),
            ),
        }
    }
}

pub trait SandboxIdentityLookup: Send + Sync {
    fn lookup(&self, peer_ip: IpAddr) -> Option<SandboxIdentity>;
}

#[derive(Debug, Clone)]
struct CachedIdentity {
    identity: SandboxIdentity,
    expires_at: Instant,
}

struct CandidateIdentity {
    identity: SandboxIdentity,
    expires_at: Option<Instant>,
}

fn insert_candidate(
    next: &mut HashMap<IpAddr, CandidateIdentity>,
    ambiguous: &mut HashSet<IpAddr>,
    ip: IpAddr,
    candidate: CandidateIdentity,
) {
    if ambiguous.contains(&ip) {
        return;
    }
    match next.entry(ip) {
        Entry::Occupied(existing) => {
            existing.remove();
            ambiguous.insert(ip);
        }
        Entry::Vacant(slot) => {
            slot.insert(candidate);
        }
    }
}

pub struct IdentityResolver {
    socket_path: PathBuf,
    state_dir: PathBuf,
    policy_dir: PathBuf,
    sandboxd_root: PathBuf,
    cache: RwLock<HashMap<IpAddr, CachedIdentity>>,
    ttl: Duration,
}

impl IdentityResolver {
    pub fn new_default() -> Self {
        Self::with_paths(
            PathBuf::from(DEFAULT_JIUWENBOX_SOCKET),
            PathBuf::from(DEFAULT_JIUWENBOX_STATE_DIR),
            PathBuf::from(DEFAULT_JIUWENBOX_POLICY_DIR),
            PathBuf::from(DEFAULT_SANDBOXD_CONTAINERS_ROOT),
            CACHE_TTL,
        )
    }

    pub(crate) fn with_paths(
        socket_path: PathBuf,
        state_dir: PathBuf,
        policy_dir: PathBuf,
        sandboxd_root: PathBuf,
        ttl: Duration,
    ) -> Self {
        Self {
            socket_path,
            state_dir,
            policy_dir,
            sandboxd_root,
            cache: RwLock::new(HashMap::new()),
            ttl,
        }
    }

    pub async fn refresh(&self) -> Result<()> {
        let mut next: HashMap<IpAddr, CandidateIdentity> = HashMap::new();
        let mut ambiguous: HashSet<IpAddr> = HashSet::new();

        let jwb_result =
            jiuwenbox::load_identities(&self.socket_path, &self.state_dir, &self.policy_dir).await;
        let mut jwb_ok = false;
        match jwb_result {
            Ok(items) => {
                jwb_ok = true;
                for (ip, identity) in items {
                    insert_candidate(
                        &mut next,
                        &mut ambiguous,
                        ip,
                        CandidateIdentity {
                            identity,
                            expires_at: None,
                        },
                    );
                }
            }
            Err(e) => {
                eprintln!("cvproxyd: identity refresh: jiuwenbox lookup failed: {e:#}");
            }
        }

        let sbox_result = sandboxd::load_identities(&self.sandboxd_root);
        let mut sbox_ok = false;
        match sbox_result {
            Ok(items) => {
                sbox_ok = true;
                for (ip, identity) in items {
                    insert_candidate(
                        &mut next,
                        &mut ambiguous,
                        ip,
                        CandidateIdentity {
                            identity,
                            expires_at: None,
                        },
                    );
                }
            }
            Err(e) => {
                eprintln!("cvproxyd: identity refresh: sandboxd lookup failed: {e:#}");
            }
        }

        if !jwb_ok && !sbox_ok {
            return Err(anyhow!("both local sandbox identity sources failed"));
        }

        // If one source failed temporarily, keep its previous entries until
        // their original TTL expires. Do not extend their TTL on every
        // refresh: a persistent source failure must eventually fail closed.
        if !jwb_ok || !sbox_ok {
            let now = Instant::now();
            let old = self.cache.read().unwrap_or_else(|e| e.into_inner());
            for (ip, cached) in old.iter() {
                let keep = match cached.identity.runtime {
                    SandboxRuntime::Supervisor => !jwb_ok,
                    SandboxRuntime::Runsc => !sbox_ok,
                };
                if keep && cached.expires_at > now {
                    insert_candidate(
                        &mut next,
                        &mut ambiguous,
                        *ip,
                        CandidateIdentity {
                            identity: cached.identity.clone(),
                            expires_at: Some(cached.expires_at),
                        },
                    );
                }
            }
        }

        if !ambiguous.is_empty() {
            let mut ips: Vec<String> = ambiguous.iter().map(ToString::to_string).collect();
            ips.sort();
            eprintln!(
                "cvproxyd: identity refresh: ambiguous sandbox identity for {}",
                ips.join(",")
            );
        }

        let fresh_expires_at = Instant::now() + self.ttl;
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        *cache = next
            .into_iter()
            .map(|(ip, candidate)| {
                (
                    ip,
                    CachedIdentity {
                        identity: candidate.identity,
                        expires_at: candidate.expires_at.unwrap_or(fresh_expires_at),
                    },
                )
            })
            .collect();
        Ok(())
    }

    pub fn spawn_refresh_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if let Err(e) = self.refresh().await {
                eprintln!("cvproxyd: identity refresh failed: {e:#}");
            }
            let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(e) = self.refresh().await {
                    eprintln!("cvproxyd: identity refresh failed: {e:#}");
                }
            }
        })
    }
}

impl SandboxIdentityLookup for IdentityResolver {
    fn lookup(&self, peer_ip: IpAddr) -> Option<SandboxIdentity> {
        let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
        cache
            .get(&peer_ip)
            .filter(|cached| cached.expires_at > Instant::now())
            .map(|cached| cached.identity.clone())
    }
}

pub(crate) fn extract_user_from_text(text: &str) -> Option<String> {
    let mut rest = text;
    while let Some(index) = rest.find("/users/") {
        let after = &rest[index + "/users/".len()..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(after.len());
        let user = &after[..end];
        if !user.is_empty() {
            return Some(user.to_string());
        }
        rest = &after[end..];
    }
    None
}

pub(crate) fn lookup_timeout() -> Duration {
    LOOKUP_TIMEOUT
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn extracts_user_from_agent_policy_paths() {
        assert_eq!(
            extract_user_from_text(
                "JIUWENSWARM_USER_DIRECTORY: /run/afs/imports/node-192-168-1-2/users/credtest1"
            ),
            Some("credtest1".to_string())
        );
        assert_eq!(
            extract_user_from_text("  - host_path: /run/afs/imports/node-a/users/alice/workspace"),
            Some("alice".to_string())
        );
        assert_eq!(extract_user_from_text("no user path"), None);
    }

    #[test]
    fn sandboxd_bundle_extracts_ip_and_user() {
        let root =
            std::env::temp_dir().join(format!("credvault-identity-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bundle = root.join("sbox-test");
        write_file(
            &bundle.join("config.json"),
            r#"{
                "annotations": {
                    "sandbox.akernel.dev/resource-interface": "{\"ip\":\"10.88.0.42\"}",
                    "adx.environment_id": "default-tools-test"
                },
                "mounts": [
                    {"source": "/run/afs/imports/node-x/users/bob/workspace"}
                ]
            }"#,
        );
        let items = sandboxd::load_identities(&root).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "10.88.0.42".parse::<IpAddr>().unwrap());
        assert_eq!(items[0].1.user_name, "bob");
        assert_eq!(items[0].1.runtime, SandboxRuntime::Runsc);
        assert_eq!(items[0].1.source, IdentitySource::SandboxdBundle);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_falls_back_to_local_state_when_socket_is_missing() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-state-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("sandboxes");
        let policy_dir = root.join("policies");
        write_file(
            &state_dir.join("sb-1.json"),
            r#"{"ip_address":"100.64.1.2"}"#,
        );
        write_file(
            &policy_dir.join("sb-1_sandbox_policy.yaml"),
            "environment:\n  JIUWENSWARM_USER_DIRECTORY: /run/afs/imports/node-x/users/carol\n",
        );
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            state_dir,
            policy_dir,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        let identity = resolver
            .lookup("100.64.1.2".parse::<IpAddr>().unwrap())
            .expect("identity from state fallback");
        assert_eq!(identity.user_name, "carol");
        assert_eq!(identity.runtime, SandboxRuntime::Supervisor);
        assert_eq!(identity.source, IdentitySource::JiuwenboxFile);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_marks_duplicate_ip_identities_ambiguous() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-ambiguous-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("sandboxes");
        let policy_dir = root.join("policies");
        for (id, user) in [("sb-a", "alice"), ("sb-b", "bob")] {
            write_file(
                &state_dir.join(format!("{id}.json")),
                r#"{"ip_address":"100.64.1.9"}"#,
            );
            write_file(
                &policy_dir.join(format!("{id}_sandbox_policy.yaml")),
                &format!(
                    "environment:\n  JIUWENSWARM_USER_DIRECTORY: /run/afs/imports/node-x/users/{user}\n"
                ),
            );
        }
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            state_dir,
            policy_dir,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        assert!(resolver
            .lookup("100.64.1.9".parse::<IpAddr>().unwrap())
            .is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_does_not_extend_retained_identity_ttl_on_partial_failure() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-ttl-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("sandboxes");
        let policy_dir = root.join("policies");
        write_file(
            &state_dir.join("sb-1.json"),
            r#"{"ip_address":"100.64.1.10"}"#,
        );
        write_file(
            &policy_dir.join("sb-1_sandbox_policy.yaml"),
            "environment:\n  JIUWENSWARM_USER_DIRECTORY: /run/afs/imports/node-x/users/carol\n",
        );
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            state_dir.clone(),
            policy_dir,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        let ip = "100.64.1.10".parse::<IpAddr>().unwrap();
        let original_expiry = resolver
            .cache
            .read()
            .unwrap()
            .get(&ip)
            .expect("initial identity")
            .expires_at;

        // Make jiuwenbox lookup fail while sandboxd (missing root -> empty) succeeds.
        fs::remove_dir_all(&state_dir).unwrap();
        fs::write(&state_dir, "not-a-directory").unwrap();
        resolver.refresh().await.unwrap();

        let retained_expiry = resolver
            .cache
            .read()
            .unwrap()
            .get(&ip)
            .expect("retained identity")
            .expires_at;
        assert_eq!(retained_expiry, original_expiry);
        let _ = fs::remove_dir_all(&root);
    }
}
