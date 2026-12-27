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
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

mod jiuwenbox;
mod sandboxd;

pub const DEFAULT_JIUWENBOX_SOCKET: &str = "/run/jiuwenbox/jiuwenbox.sock";
pub const DEFAULT_JIUWENBOX_WORKERS_DIR: &str = "/root/.jiuwenbox/workers";
pub const DEFAULT_SANDBOXD_CONTAINERS_ROOT: &str = "/var/lib/agentos-sandboxd/root/containers";

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const CACHE_TTL: Duration = Duration::from_secs(15);
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(200);
const ON_DEMAND_MIN_INTERVAL: Duration = Duration::from_secs(1);
const ON_DEMAND_TIMEOUT: Duration = Duration::from_millis(300);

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

    pub fn from_resolved(identity: Option<SandboxIdentity>) -> SandboxIdentityState {
        match identity {
            Some(identity) => SandboxIdentityState::Resolved(identity),
            None => SandboxIdentityState::Unknown,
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

    /// Resolve a cache miss on demand. Implementations may perform bounded
    /// local lookups; the default keeps cache-only test doubles simple.
    fn resolve<'a>(
        &'a self,
        peer_ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Option<SandboxIdentity>> + Send + 'a>> {
        let identity = self.lookup(peer_ip);
        Box::pin(std::future::ready(identity))
    }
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
    workers_dir: PathBuf,
    sandboxd_root: PathBuf,
    cache: RwLock<HashMap<IpAddr, CachedIdentity>>,
    ttl: Duration,
    refresh_lock: tokio::sync::Mutex<()>,
    last_refresh_at: std::sync::Mutex<Option<Instant>>,
}

impl IdentityResolver {
    pub fn new_default() -> Self {
        Self::with_paths(
            PathBuf::from(DEFAULT_JIUWENBOX_SOCKET),
            PathBuf::from(DEFAULT_JIUWENBOX_WORKERS_DIR),
            PathBuf::from(DEFAULT_SANDBOXD_CONTAINERS_ROOT),
            CACHE_TTL,
        )
    }

    pub(crate) fn with_paths(
        socket_path: PathBuf,
        workers_dir: PathBuf,
        sandboxd_root: PathBuf,
        ttl: Duration,
    ) -> Self {
        Self {
            socket_path,
            workers_dir,
            sandboxd_root,
            cache: RwLock::new(HashMap::new()),
            ttl,
            refresh_lock: tokio::sync::Mutex::new(()),
            last_refresh_at: std::sync::Mutex::new(None),
        }
    }

    fn mark_refresh(&self) {
        let mut last = self
            .last_refresh_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *last = Some(Instant::now());
    }

    fn refresh_too_recent(&self) -> bool {
        let last = self
            .last_refresh_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        last.is_some_and(|at| at.elapsed() < ON_DEMAND_MIN_INTERVAL)
    }

    pub async fn refresh(&self) -> Result<()> {
        let _guard = self.refresh_lock.lock().await;
        let result = self.refresh_locked().await;
        self.mark_refresh();
        result
    }

    async fn refresh_locked(&self) -> Result<()> {
        let mut next: HashMap<IpAddr, CandidateIdentity> = HashMap::new();
        let mut ambiguous: HashSet<IpAddr> = HashSet::new();

        let jwb_result = jiuwenbox::load_identities(&self.socket_path, &self.workers_dir).await;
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

    async fn resolve_identity_on_miss(&self, peer_ip: IpAddr) -> Option<SandboxIdentity> {
        if let Some(identity) = self.lookup(peer_ip) {
            return Some(identity);
        }

        let deadline = tokio::time::Instant::now() + ON_DEMAND_TIMEOUT;
        let _guard = match tokio::time::timeout_at(deadline, self.refresh_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                eprintln!(
                    "cvproxyd: identity on-demand: wait for in-progress refresh timed out for {peer_ip}"
                );
                return None;
            }
        };

        if let Some(identity) = self.lookup(peer_ip) {
            return Some(identity);
        }
        if self.refresh_too_recent() {
            return None;
        }

        let identity =
            match tokio::time::timeout_at(deadline, self.resolve_identity_locked(peer_ip)).await {
                Ok(identity) => identity,
                Err(_) => {
                    eprintln!("cvproxyd: identity on-demand: lookup timed out for {peer_ip}");
                    None
                }
            };
        self.mark_refresh();

        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        match identity {
            Some(identity) => {
                cache.insert(
                    peer_ip,
                    CachedIdentity {
                        identity: identity.clone(),
                        expires_at: Instant::now() + self.ttl,
                    },
                );
                Some(identity)
            }
            None => {
                cache.remove(&peer_ip);
                None
            }
        }
    }

    async fn resolve_identity_locked(&self, peer_ip: IpAddr) -> Option<SandboxIdentity> {
        let jwb_identity =
            match jiuwenbox::load_identity_for_ip(&self.socket_path, &self.workers_dir, peer_ip)
                .await
            {
                Ok(identity) => identity,
                Err(e) => {
                    eprintln!(
                        "cvproxyd: identity on-demand: jiuwenbox lookup failed for {peer_ip}: {e:#}"
                    );
                    None
                }
            };
        let sbox_identity = match sandboxd::load_identity_for_ip(&self.sandboxd_root, peer_ip) {
            Ok(identity) => identity,
            Err(e) => {
                eprintln!(
                    "cvproxyd: identity on-demand: sandboxd lookup failed for {peer_ip}: {e:#}"
                );
                None
            }
        };
        match (jwb_identity, sbox_identity) {
            (Some(_), Some(_)) => {
                eprintln!(
                    "cvproxyd: identity on-demand: ambiguous identity for {peer_ip} across local sources"
                );
                None
            }
            (Some(identity), None) => Some(identity),
            (None, Some(identity)) => Some(identity),
            (None, None) => None,
        }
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

    fn resolve<'a>(
        &'a self,
        peer_ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Option<SandboxIdentity>> + Send + 'a>> {
        Box::pin(async move { self.resolve_identity_on_miss(peer_ip).await })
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

    fn make_workers(root: &Path, count: usize) -> PathBuf {
        let workers = root.join("workers");
        for index in 0..count {
            fs::create_dir_all(workers.join(index.to_string()).join("policies")).unwrap();
        }
        workers
    }

    fn write_worker_state(workers: &Path, worker_index: usize, sandbox_id: &str, ip: &str) {
        write_file(
            &workers
                .join(worker_index.to_string())
                .join("sandboxes")
                .join(format!("{sandbox_id}.json")),
            &format!(r#"{{"ip_address":"{ip}"}}"#),
        );
    }

    fn write_worker_policy(workers: &Path, worker_index: usize, sandbox_id: &str, user: &str) {
        write_file(
            &workers
                .join(worker_index.to_string())
                .join("policies")
                .join(format!("{sandbox_id}_sandbox_policy.yaml")),
            &format!("environment:\n  JIUWENSWARM_USER_DIRECTORY: /home/agentos/users/{user}\n"),
        );
    }

    #[test]
    fn worker_index_matches_jiuwenbox_routing() {
        assert_eq!(
            jiuwenbox::worker_index_for_sandbox_id("adx-9e5e0368a7154e58ea14c12ecd97", 16),
            Some(4)
        );
        assert_eq!(
            jiuwenbox::worker_index_for_sandbox_id("adx-ff813b8a58c33564a87a4805f6f4", 16),
            Some(11)
        );
        assert_eq!(
            jiuwenbox::worker_index_for_sandbox_id("w3-custom-id", 16),
            Some(3)
        );
        assert_eq!(
            jiuwenbox::worker_index_for_sandbox_id("adx-anything", 1),
            Some(0)
        );
        assert_eq!(
            jiuwenbox::worker_index_for_sandbox_id("adx-anything", 0),
            None
        );
    }

    #[tokio::test]
    async fn resolver_ignores_legacy_root_policy_layout() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-legacy-ignored-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        // Legacy layout only; current code must not read it.
        write_file(
            &root.join("sandboxes").join(format!("{id}.json")),
            r#"{"ip_address":"100.64.1.1"}"#,
        );
        write_file(
            &root
                .join("policies")
                .join(format!("{id}_sandbox_policy.yaml")),
            "environment:\n  JIUWENSWARM_USER_DIRECTORY: /home/agentos/users/legacy\n",
        );
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        assert!(resolver
            .lookup("100.64.1.1".parse::<IpAddr>().unwrap())
            .is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_falls_back_to_worker_state_when_socket_is_missing() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-state-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        // sha256(id)[:8] % 4 == 0 for this id.
        write_worker_state(&workers, 0, id, "100.64.1.2");
        write_worker_policy(&workers, 0, id, "carol");
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        let identity = resolver
            .lookup("100.64.1.2".parse::<IpAddr>().unwrap())
            .expect("identity from worker state fallback");
        assert_eq!(identity.user_name, "carol");
        assert_eq!(identity.runtime, SandboxRuntime::Supervisor);
        assert_eq!(identity.source, IdentitySource::JiuwenboxFile);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_reads_worker_policy_via_jiuwenbox_api() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = std::env::temp_dir().join(format!(
            "credvault-identity-worker-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        write_worker_policy(&workers, 0, id, "erin");
        let socket_path = root.join("jiuwenbox.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            let body = format!(r#"[{{"id":"{id}","ip_address":"100.64.3.4"}}]"#);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let resolver = IdentityResolver::with_paths(
            socket_path,
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        let identity = resolver
            .lookup("100.64.3.4".parse::<IpAddr>().unwrap())
            .expect("identity from jiuwenbox API");
        assert_eq!(identity.user_name, "erin");
        assert_eq!(identity.runtime, SandboxRuntime::Supervisor);
        assert_eq!(identity.source, IdentitySource::JiuwenboxApi);
        server.await.unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_scans_workers_when_expected_policy_is_missing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = std::env::temp_dir().join(format!(
            "credvault-identity-fallback-scan-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        // Expected worker is 0, but place the policy in worker 2 to
        // exercise the abnormal-path traversal fallback.
        write_worker_policy(&workers, 2, id, "frank");
        let socket_path = root.join("jiuwenbox.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            let body = format!(r#"[{{"id":"{id}","ip_address":"100.64.3.5"}}]"#);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let resolver = IdentityResolver::with_paths(
            socket_path,
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        resolver.refresh().await.unwrap();
        let identity = resolver
            .lookup("100.64.3.5".parse::<IpAddr>().unwrap())
            .expect("identity from worker scan fallback");
        assert_eq!(identity.user_name, "frank");
        assert_eq!(identity.source, IdentitySource::JiuwenboxApi);
        server.await.unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_resolves_cache_miss_on_demand_and_updates_cache() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-on-demand-file-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        write_worker_state(&workers, 0, id, "100.64.3.6");
        write_worker_policy(&workers, 0, id, "grace");
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        let ip = "100.64.3.6".parse::<IpAddr>().unwrap();
        assert!(resolver.lookup(ip).is_none());
        let identity = resolver.resolve(ip).await.expect("on-demand identity");
        assert_eq!(identity.user_name, "grace");
        assert_eq!(identity.source, IdentitySource::JiuwenboxFile);
        assert_eq!(
            resolver.lookup(ip).expect("cached identity").user_name,
            "grace"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_on_demand_respects_refresh_throttle() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-on-demand-throttle-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        write_worker_state(&workers, 0, id, "100.64.3.7");
        write_worker_policy(&workers, 0, id, "heidi");
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        let ip = "100.64.3.7".parse::<IpAddr>().unwrap();
        *resolver
            .last_refresh_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        assert!(resolver.resolve(ip).await.is_none());
        assert!(resolver.lookup(ip).is_none());

        *resolver
            .last_refresh_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() - ON_DEMAND_MIN_INTERVAL - Duration::from_millis(10));
        let identity = resolver.resolve(ip).await.expect("after throttle window");
        assert_eq!(identity.user_name, "heidi");
        assert_eq!(identity.source, IdentitySource::JiuwenboxFile);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_on_demand_waits_for_in_progress_refresh_and_rechecks_cache() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-on-demand-wait-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let resolver = Arc::new(IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        ));
        let ip = "100.64.3.8".parse::<IpAddr>().unwrap();
        let (entered, wait_for_entry) = tokio::sync::oneshot::channel();
        let holder = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                let _guard = resolver.refresh_lock.lock().await;
                let _ = entered.send(());
                tokio::time::sleep(Duration::from_millis(30)).await;
                resolver.cache.write().unwrap().insert(
                    ip,
                    CachedIdentity {
                        identity: SandboxIdentity {
                            user_name: "ivan".to_string(),
                            runtime: SandboxRuntime::Supervisor,
                            environment_id: None,
                            source: IdentitySource::JiuwenboxFile,
                        },
                        expires_at: Instant::now() + Duration::from_secs(15),
                    },
                );
            })
        };
        wait_for_entry.await.unwrap();
        let identity = resolver
            .resolve(ip)
            .await
            .expect("cache updated while waiting for refresh");
        assert_eq!(identity.user_name, "ivan");
        holder.await.unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_on_demand_rejects_ambiguous_fallback_policies() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-on-demand-ambiguous-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        write_worker_state(&workers, 0, id, "100.64.3.9");
        // Expected worker is 0; two conflicting fallback copies make it ambiguous.
        write_worker_policy(&workers, 1, id, "judy");
        write_worker_policy(&workers, 2, id, "mallory");
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
            root.join("containers"),
            Duration::from_secs(15),
        );
        let ip = "100.64.3.9".parse::<IpAddr>().unwrap();
        assert!(resolver.resolve(ip).await.is_none());
        assert!(resolver.lookup(ip).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn resolver_marks_duplicate_ip_identities_ambiguous() {
        let root = std::env::temp_dir().join(format!(
            "credvault-identity-ambiguous-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let workers = make_workers(&root, 4);
        for (id, user) in [("w0-sb-a", "alice"), ("w0-sb-b", "bob")] {
            write_worker_state(&workers, 0, id, "100.64.1.9");
            write_worker_policy(&workers, 0, id, user);
        }
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers,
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
        let workers = make_workers(&root, 4);
        let id = "adx-9e5e0368a7154e58ea14c12ecd97";
        write_worker_state(&workers, 0, id, "100.64.1.10");
        write_worker_policy(&workers, 0, id, "carol");
        let resolver = IdentityResolver::with_paths(
            root.join("missing.sock"),
            workers.clone(),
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
        fs::remove_dir_all(&workers).unwrap();
        fs::write(&workers, "not-a-directory").unwrap();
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
