//! Management-plane business operations.
//!
//! Every operation is dispatched from [`execute`]. The `admin` adapter parses
//! HTTP, checks that the peer is root, maps method+path to one operation, and
//! composes CA reporting from `trust::CaState`; credential validation,
//! persistence and runtime swap happen in this module.
//!
//! Every mutating operation holds the admin mutex, validates the complete
//! credential set, writes exactly one object (a credential in `cvstore`),
//! builds a new runtime snapshot and swaps it in. A failed write leaves both
//! the persisted and the in-memory state as they were.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;

use super::model::{self, Credential, CredentialSet, CredentialType, SCHEMA_VERSION};
use super::placeholder;
use super::runtime::{self, Runtime, Shared};
use super::store_client::{
    credential_from_object, credential_object, Status, StoreClient, StoreError,
};

pub struct Ctx {
    pub shared: Shared,
    pub store: Arc<StoreClient>,
    admin: AsyncMutex<()>,
    refresh_gate: Arc<RefreshGate>,
    /// Listener address actually bound at startup (from the bootstrap config);
    /// reported by `health`. Changing it is a bootstrap-config edit plus a
    /// restart, not a management operation.
    pub bound_transparent: String,
    pub started: Instant,
}

impl Ctx {
    pub fn new(
        shared: Shared,
        store: Arc<StoreClient>,
        bound_transparent: String,
        refresh_gate: Arc<RefreshGate>,
    ) -> Arc<Ctx> {
        Arc::new(Ctx {
            shared,
            store,
            admin: AsyncMutex::new(()),
            refresh_gate,
            bound_transparent,
            started: Instant::now(),
        })
    }
}

/// Single-flight cache for credential refreshes.
///
/// The periodic task and `health` are both refresh triggers. A caller that
/// arrives while a refresh is already in progress waits for that refresh to
/// finish and reuses its result instead of starting another load.
pub struct RefreshGate {
    state: AsyncMutex<RefreshState>,
    epoch: AtomicU64,
}

struct RefreshState {
    epoch: u64,
    last: Option<Result<bool, String>>,
}

impl RefreshGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: AsyncMutex::new(RefreshState {
                epoch: 0,
                last: None,
            }),
            epoch: AtomicU64::new(0),
        })
    }

    async fn run<F, Fut>(&self, work: F) -> Result<bool>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        let observed = self.epoch.load(Ordering::Acquire);
        let mut state = self.state.lock().await;
        if state.epoch != observed {
            return match &state.last {
                Some(Ok(changed)) => Ok(*changed),
                Some(Err(message)) => Err(anyhow!(message.clone())),
                None => Ok(false),
            };
        }
        let result = work().await;
        state.epoch += 1;
        state.last = Some(
            result
                .as_ref()
                .map(|changed| *changed)
                .map_err(|e| format!("{e:#}")),
        );
        self.epoch.store(state.epoch, Ordering::Release);
        result
    }
}

#[derive(Debug)]
pub struct CtlError {
    pub code: &'static str,
    pub message: String,
}

impl CtlError {
    pub fn new(code: &'static str, message: impl std::fmt::Display) -> CtlError {
        CtlError {
            code,
            message: message.to_string(),
        }
    }

    pub fn invalid(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("invalid_argument", message)
    }

    pub fn unsupported(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("unsupported", message)
    }

    pub fn not_found(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("not_found", message)
    }

    pub fn conflict(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("conflict", message)
    }

    pub fn already_exists(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("already_exists", message)
    }

    pub fn internal(message: impl std::fmt::Display) -> CtlError {
        CtlError::new("internal", message)
    }

    pub fn from_store(e: StoreError) -> CtlError {
        CtlError::new("store", e)
    }
}

pub type CtlResult = Result<Value, CtlError>;

/// Single dispatch point.
pub async fn execute(ctx: &Ctx, op: &str, args: Value) -> CtlResult {
    let args = if args.is_null() {
        Value::Object(Default::default())
    } else {
        args
    };
    if !args.is_object() {
        return Err(CtlError::invalid("args must be a JSON object"));
    }
    match op {
        "health" => health(ctx).await,
        "credentials.list" => credentials_list(ctx).await,
        "credential.get" => credential_get(ctx, &args).await,
        "credential.add" => credential_add(ctx, &args).await,
        "credential.update" => credential_update(ctx, &args).await,
        "credential.remove" => credential_remove(ctx, &args).await,
        "validate" => validate(ctx).await,
        "dump" => dump(ctx, &args).await,
        other => Err(CtlError::unsupported(format!("unknown op {other}"))),
    }
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn arg_str(args: &Value, key: &str) -> Result<String, CtlError> {
    match args.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(CtlError::invalid(format!("{key} must be a string"))),
        None => Err(CtlError::invalid(format!("missing {key}"))),
    }
}

fn arg_opt_str(args: &Value, key: &str) -> Result<Option<String>, CtlError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(CtlError::invalid(format!("{key} must be a string"))),
    }
}

fn arg_bool(args: &Value, key: &str) -> Result<bool, CtlError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CtlError::invalid(format!("{key} must be a boolean"))),
    }
}

fn arg_str_vec(args: &Value, key: &str) -> Result<Option<Vec<String>>, CtlError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    _ => {
                        return Err(CtlError::invalid(format!(
                            "{key} must be an array of strings"
                        )))
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(CtlError::invalid(format!(
            "{key} must be an array of strings"
        ))),
    }
}

/// The accepted keys of one request body, closed: a misspelt key would
/// otherwise be dropped and silently widen or narrow the credential.
fn reject_unknown_keys(args: &Value, accepted: &[&str]) -> Result<(), CtlError> {
    let Some(obj) = args.as_object() else {
        return Err(CtlError::invalid("args must be a JSON object"));
    };
    if let Some(unknown) = obj.keys().find(|k| !accepted.contains(&k.as_str())) {
        return Err(CtlError::invalid(format!(
            "unknown field {unknown:?}; accepted fields: {}",
            accepted.join(", ")
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// State access and swap
// ---------------------------------------------------------------------------

async fn current_credentials(ctx: &Ctx) -> CredentialSet {
    let rt = runtime::snapshot(&ctx.shared).await;
    rt.credentials.clone()
}

/// Validates and installs a new snapshot. The caller has already written the
/// persisted state.
async fn swap(ctx: &Ctx, rt: Runtime) {
    let mut guard = ctx.shared.write().await;
    *guard = Arc::new(rt);
}

/// Publishes edited credentials to the data plane, reusing the CA and origin
/// TLS configuration from the current snapshot. The CA is immutable for the
/// lifetime of the process; rotation is a file replacement plus a restart.
async fn publish_credentials(ctx: &Ctx, credentials: &CredentialSet) -> Result<(), CtlError> {
    credentials.validate().map_err(CtlError::invalid)?;
    let current = runtime::snapshot(&ctx.shared).await;
    let rt = current
        .with_credentials(credentials.clone())
        .map_err(|e| CtlError::internal(format!("build runtime: {e:#}")))?;
    swap(ctx, rt).await;
    Ok(())
}

async fn put_credential(ctx: &Ctx, credential: &Credential) -> Result<(), CtlError> {
    let bytes = serde_json::to_vec_pretty(credential)
        .map_err(|e| CtlError::internal(format!("encode credential: {e}")))?;
    ctx.store
        .data_put(&credential_object(&credential.fake_cred), &bytes)
        .await
        .map_err(CtlError::from_store)
}

async fn delete_credential(ctx: &Ctx, fake_cred: &str) -> Result<(), CtlError> {
    match ctx.store.data_delete(&credential_object(fake_cred)).await {
        Ok(()) | Err(StoreError::Status(Status::NotFound)) => Ok(()),
        Err(e) => Err(CtlError::from_store(e)),
    }
}

/// Allocates a fresh fakecred that is unique in the current set.
fn allocate_key(credentials: &CredentialSet) -> Result<String, CtlError> {
    for _ in 0..8 {
        let candidate = placeholder::generate_key();
        if !credentials.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    Err(CtlError::internal("could not allocate a unique fakecred"))
}

/// Returns the caller-supplied fakecred when present, after checking its shape
/// and that it is unused; otherwise allocates a new one. The fakecred is the
/// storage key, so a collision is rejected instead of overwriting.
fn resolve_fake_cred(args: &Value, credentials: &CredentialSet) -> Result<String, CtlError> {
    match arg_opt_str(args, "fake_cred")? {
        Some(fake) => {
            if !placeholder::valid_key(&fake) {
                return Err(CtlError::invalid(format!("invalid fake_cred {fake:?}")));
            }
            if credentials.contains_key(&fake) {
                return Err(CtlError::conflict(format!(
                    "fake_cred {fake:?} already belongs to another credential"
                )));
            }
            Ok(fake)
        }
        None => allocate_key(credentials),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Creates one credential. `name` must be unique; `fake_cred` may be supplied
/// explicitly (it is the storage key and must be unused) and is allocated here
/// when omitted; `real_cred` is inside the same object.
async fn credential_add(ctx: &Ctx, args: &Value) -> CtlResult {
    reject_unknown_keys(
        args,
        &[
            "name",
            "type",
            "user_id",
            "user_name",
            "real_cred",
            "allowed_hosts",
            "rules",
            "fake_cred",
        ],
    )?;
    let _guard = ctx.admin.lock().await;
    let name = arg_str(args, "name")?;
    if !model::valid_ident(&name, 64) {
        return Err(CtlError::invalid(format!(
            "invalid credential name {name:?}"
        )));
    }
    let kind = match arg_str(args, "type")?.as_str() {
        "https" => CredentialType::Https,
        "http" => CredentialType::Http,
        other => {
            return Err(CtlError::invalid(format!(
                "unsupported credential type {other:?}; only \"https\" and \"http\" are accepted"
            )))
        }
    };
    let user_id = arg_str(args, "user_id")?;
    let user_name = arg_str(args, "user_name")?;
    let real_cred = arg_str(args, "real_cred")?;
    let allowed_hosts = arg_str_vec(args, "allowed_hosts")?
        .ok_or_else(|| CtlError::invalid("missing allowed_hosts"))?;
    let rules = args.get("rules").cloned().filter(|v| !v.is_null());

    let credentials = current_credentials(ctx).await;
    if credentials.name_taken(&name, None) {
        return Err(CtlError::already_exists(format!(
            "credential name {name:?} already exists"
        )));
    }
    let fake_cred = resolve_fake_cred(args, &credentials)?;
    let credential = Credential {
        schema_version: SCHEMA_VERSION,
        name,
        kind,
        user_id,
        user_name,
        fake_cred,
        real_cred,
        allowed_hosts,
        rules,
    };
    model::validate_credential(&credential, &credential.fake_cred).map_err(CtlError::invalid)?;
    let mut next = credentials.clone();
    next.insert(credential.clone());
    next.validate().map_err(CtlError::invalid)?;

    put_credential(ctx, &credential).await?;
    let view = credential_view(&credential);
    publish_credentials(ctx, &next).await?;
    Ok(view)
}

async fn credential_update(ctx: &Ctx, args: &Value) -> CtlResult {
    reject_unknown_keys(
        args,
        &[
            "fake_cred",
            "name",
            "user_id",
            "user_name",
            "allowed_hosts",
            "rules",
        ],
    )?;
    let _guard = ctx.admin.lock().await;
    let fake_cred = arg_str(args, "fake_cred")?;
    let mut credentials = current_credentials(ctx).await;
    let mut credential = credentials
        .get(&fake_cred)
        .cloned()
        .ok_or_else(|| CtlError::not_found(format!("credential {fake_cred} not found")))?;

    let mut changed = false;
    if let Some(name) = arg_opt_str(args, "name")? {
        if !model::valid_ident(&name, 64) {
            return Err(CtlError::invalid(format!(
                "invalid credential name {name:?}"
            )));
        }
        if credentials.name_taken(&name, Some(&fake_cred)) {
            return Err(CtlError::already_exists(format!(
                "credential name {name:?} already exists"
            )));
        }
        credential.name = name;
        changed = true;
    }
    if let Some(user_id) = arg_opt_str(args, "user_id")? {
        credential.user_id = user_id;
        changed = true;
    }
    if let Some(user_name) = arg_opt_str(args, "user_name")? {
        credential.user_name = user_name;
        changed = true;
    }
    if let Some(hosts) = arg_str_vec(args, "allowed_hosts")? {
        credential.allowed_hosts = hosts;
        changed = true;
    }
    if let Some(rules) = args.get("rules") {
        credential.rules = if rules.is_null() {
            None
        } else {
            Some(rules.clone())
        };
        changed = true;
    }
    if !changed {
        return Err(CtlError::invalid("no fields supplied"));
    }
    model::validate_credential(&credential, &fake_cred).map_err(CtlError::invalid)?;
    credentials.insert(credential.clone());
    credentials.validate().map_err(CtlError::invalid)?;

    put_credential(ctx, &credential).await?;
    let view = credential_view(&credential);
    publish_credentials(ctx, &credentials).await?;
    Ok(view)
}

async fn credential_remove(ctx: &Ctx, args: &Value) -> CtlResult {
    reject_unknown_keys(args, &["fake_cred"])?;
    let _guard = ctx.admin.lock().await;
    let fake_cred = arg_str(args, "fake_cred")?;
    let mut credentials = current_credentials(ctx).await;
    if !credentials.contains_key(&fake_cred) {
        return Err(CtlError::not_found(format!(
            "credential {fake_cred} not found"
        )));
    }
    credentials.remove(&fake_cred);
    delete_credential(ctx, &fake_cred).await?;
    publish_credentials(ctx, &credentials).await?;
    Ok(json!({ "fake_cred": fake_cred }))
}

/// Read-only projection. It never carries `real_cred` or `schema_version`.
fn credential_view(c: &Credential) -> Value {
    json!({
        "name": c.name,
        "type": c.kind.as_str(),
        "user_id": c.user_id,
        "user_name": c.user_name,
        "fake_cred": c.fake_cred,
        "allowed_hosts": c.allowed_hosts,
        "rules": c.rules,
    })
}

async fn credentials_list(ctx: &Ctx) -> CtlResult {
    let rt = runtime::snapshot(&ctx.shared).await;
    let credentials: Vec<Value> = rt.credentials.values().map(credential_view).collect();
    Ok(json!({ "credentials": credentials }))
}

async fn credential_get(ctx: &Ctx, args: &Value) -> CtlResult {
    let fake_cred = arg_str(args, "fake_cred")?;
    let rt = runtime::snapshot(&ctx.shared).await;
    let credential = rt
        .credentials
        .get(&fake_cred)
        .ok_or_else(|| CtlError::not_found(format!("credential {fake_cred} not found")))?;
    Ok(credential_view(credential))
}

async fn health(ctx: &Ctx) -> CtlResult {
    let (store, status) =
        match refresh_credentials(&ctx.shared, &ctx.store, &ctx.refresh_gate).await {
            Ok(_) => ("ok", "ok"),
            Err(_) => ("unavailable", "degraded"),
        };
    let rt = runtime::snapshot(&ctx.shared).await;
    Ok(json!({
        "status": status,
        "version": env!("CARGO_PKG_VERSION"),
        "listen_transparent": ctx.bound_transparent,
        "credentials": rt.credentials.len(),
        "store": store,
        "uptime_ms": ctx.started.elapsed().as_millis() as u64,
    }))
}

/// Reloads every `data/<fake_cred>` from disk and reports every violation
/// instead of stopping at the first one.
async fn validate(ctx: &Ctx) -> CtlResult {
    let mut violations = Vec::new();

    let mut credentials = CredentialSet::new();
    for name in ctx.store.data_list().await.map_err(CtlError::from_store)? {
        let Some(id) = credential_from_object(&name) else {
            violations.push(format!(
                "data/{name}: not a credential object (V1 stores each credential as \
                 data/<fake_cred>; old storage format)"
            ));
            continue;
        };
        match ctx.store.data_get(&name).await {
            Ok(bytes) => match model::parse_credential(&bytes, id) {
                Ok(credential) => credentials.insert(credential),
                Err(e) => violations.push(format!("data/{name}: {e:#}")),
            },
            Err(e) => violations.push(format!("data/{name}: {e}")),
        }
    }
    if let Err(e) = credentials.validate() {
        violations.push(format!("credentials: {e:#}"));
    }
    Ok(json!({ "violations": violations }))
}

async fn dump(ctx: &Ctx, args: &Value) -> CtlResult {
    reject_unknown_keys(args, &["secrets", "redacted"])?;
    let secrets = arg_bool(args, "secrets")?;
    let redacted = arg_bool(args, "redacted")?;
    if secrets && redacted {
        return Err(CtlError::invalid(
            "secrets and redacted are mutually exclusive",
        ));
    }
    let credentials = current_credentials(ctx).await;
    let mut credentials_json =
        serde_json::to_value(credentials.as_map()).map_err(CtlError::internal)?;

    // Real credential values are masked unless `--secrets` is given.
    if !secrets {
        if let Some(map) = credentials_json.as_object_mut() {
            for credential in map.values_mut() {
                if let Some(obj) = credential.as_object_mut() {
                    obj.remove("real_cred");
                }
            }
        }
    }

    if redacted {
        if let Some(map) = credentials_json.as_object_mut() {
            for credential in map.values_mut() {
                let obj = credential.as_object();
                let pick = |key: &str| obj.and_then(|o| o.get(key)).cloned().unwrap_or(Value::Null);
                *credential = json!({
                    "name": pick("name"),
                    "type": pick("type"),
                    "user_id": pick("user_id"),
                    "user_name": pick("user_name"),
                    "fake_cred": pick("fake_cred"),
                });
            }
        }
    }

    Ok(json!({
        "credentials": credentials_json,
    }))
}

// ---------------------------------------------------------------------------
// Startup load
// ---------------------------------------------------------------------------

/// Reloads credentials from the store and atomically swaps the runtime
/// snapshot when it changed. Returns `true` when the snapshot was replaced.
///
/// Refresh triggers (the periodic task and `health`) are coalesced through
/// `gate`: a trigger that arrives while a refresh is running waits for that
/// refresh and observes its result instead of loading the store again.
/// A concurrent management update wins over the stale comparison.
pub async fn refresh_credentials(
    shared: &Shared,
    store: &StoreClient,
    gate: &RefreshGate,
) -> Result<bool> {
    gate.run(|| perform_refresh(shared, store)).await
}

async fn perform_refresh(shared: &Shared, store: &StoreClient) -> Result<bool> {
    let before = runtime::snapshot(shared).await;
    let fresh = load_credentials(store).await?;
    let current = runtime::snapshot(shared).await;
    if current.credentials == fresh {
        return Ok(false);
    }
    let next = current
        .with_credentials(fresh)
        .context("build runtime from refreshed credentials")?;
    let mut guard = shared.write().await;
    if guard.credentials == before.credentials {
        *guard = Arc::new(next);
        eprintln!(
            "cvproxyd: refreshed {} credential(s) from the vault",
            guard.credentials.len()
        );
        return Ok(true);
    }
    Ok(false)
}

/// Loads and fully validates every `data/<fake_cred>` object. Any other object
/// name in `data` is a storage error and refuses startup. The daemon's own
/// configuration is loaded separately by the config module.
pub async fn load_credentials(store: &StoreClient) -> Result<CredentialSet> {
    let mut credentials = CredentialSet::new();
    for name in store.data_list().await.context("data_list")? {
        let Some(id) = credential_from_object(&name) else {
            bail!(
                "data/{name}: not a credential object; V1 stores each credential as \
                 data/<fake_cred> (old storage format; rebuild the vault)"
            );
        };
        let bytes = store
            .data_get(&name)
            .await
            .with_context(|| format!("read data/{name}"))?;
        let credential = model::parse_credential(&bytes, id)?;
        credentials.insert(credential);
    }
    credentials.validate().context("credential validation")?;
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE: &str = "fcred-0123456789abcdef0123456789abcdef";

    fn set_with(fake: &str) -> CredentialSet {
        let mut set = CredentialSet::new();
        set.insert(Credential {
            schema_version: SCHEMA_VERSION,
            name: "existing".to_string(),
            kind: CredentialType::Https,
            user_id: "alice".to_string(),
            user_name: "alice".to_string(),
            fake_cred: fake.to_string(),
            real_cred: "sk-existing".to_string(),
            allowed_hosts: vec!["api.example.com".to_string()],
            rules: None,
        });
        set
    }

    #[test]
    fn explicit_fake_cred_is_used() {
        let args = json!({"fake_cred": FAKE});
        assert_eq!(
            resolve_fake_cred(&args, &CredentialSet::new()).expect("accepted"),
            FAKE
        );
    }

    #[test]
    fn omitted_fake_cred_is_generated() {
        let fake = resolve_fake_cred(&json!({}), &CredentialSet::new()).expect("generated");
        assert!(placeholder::valid_key(&fake));
    }

    #[test]
    fn null_fake_cred_is_generated() {
        let fake = resolve_fake_cred(&json!({"fake_cred": null}), &CredentialSet::new())
            .expect("generated");
        assert!(placeholder::valid_key(&fake));
    }

    #[test]
    fn malformed_fake_cred_is_rejected() {
        let err = resolve_fake_cred(&json!({"fake_cred": "not-a-key"}), &CredentialSet::new())
            .unwrap_err();
        assert_eq!(err.code, "invalid_argument");
    }

    #[test]
    fn colliding_fake_cred_is_rejected() {
        let err = resolve_fake_cred(&json!({"fake_cred": FAKE}), &set_with(FAKE)).unwrap_err();
        assert_eq!(err.code, "conflict");
    }

    #[tokio::test]
    async fn refresh_gate_coalesces_concurrent_triggers() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Notify;

        let gate = RefreshGate::new();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));

        let run_one = {
            let gate = gate.clone();
            let started = started.clone();
            let release = release.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                gate.run(|| async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Ok(true)
                })
                .await
            })
        };
        started.notified().await;
        let run_two = {
            let gate = gate.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                gate.run(|| async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(false)
                })
                .await
            })
        };
        tokio::task::yield_now().await;
        release.notify_one();
        assert!(run_one.await.unwrap().unwrap());
        assert!(run_two.await.unwrap().unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A trigger after the first refresh completed starts a new refresh.
        let third = gate
            .run(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            })
            .await
            .unwrap();
        assert!(third);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn refresh_gate_shares_in_flight_failure() {
        use tokio::sync::Notify;

        let gate = RefreshGate::new();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let run_one = {
            let gate = gate.clone();
            let started = started.clone();
            let release = release.clone();
            tokio::spawn(async move {
                gate.run(|| async {
                    started.notify_one();
                    release.notified().await;
                    Err(anyhow!("boom"))
                })
                .await
            })
        };
        started.notified().await;
        let run_two = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.run(|| async { Ok(true) }).await })
        };
        tokio::task::yield_now().await;
        release.notify_one();
        assert!(run_one.await.unwrap().is_err());
        let err = run_two.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("boom"));
    }
}
