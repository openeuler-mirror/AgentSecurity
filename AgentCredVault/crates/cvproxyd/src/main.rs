//! cvproxyd binary: startup, listeners, shutdown.

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use tokio::net::TcpListener;

use cvproxyd::admin;
use cvproxyd::capture::{self, Iptables};
use cvproxyd::config::{self, CaptureMode, Settings};
use cvproxyd::credential::{self, Ctx, Runtime, StoreClient};
use cvproxyd::identity::{IdentityResolver, SandboxIdentityLookup};
use cvproxyd::ingress;
use cvproxyd::log;
use cvproxyd::proxy;
use cvproxyd::trust;

#[derive(Parser)]
#[command(name = "cvproxyd", version, about = "credential-isolation daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon (one instance per machine)
    Run(RunArgs),
    /// Remove the netfilter capture rules installed by the daemon
    ///
    /// Normal exit removes the rules itself, and a hard kill is cleaned up by
    /// the process reaper. This command is the manual recovery path for
    /// leftover rules; capture is fail-open while no daemon is running.
    UninstallCapture(RunArgs),
}

/// The only bootstrap input on the command line is the config file path.
/// Every parameter comes from that file or a built-in default; environment
/// variables are not a source.
#[derive(Args)]
struct RunArgs {
    /// JSON file with bootstrap parameters
    #[arg(long)]
    config: Option<PathBuf>,
}

impl RunArgs {
    fn settings(&self) -> Result<Settings> {
        let (file, used) = config::load(
            self.config.as_deref(),
            Path::new(config::DEFAULT_CONFIG_FILE),
        )?;
        if let Some(path) = used {
            eprintln!("cvproxyd: bootstrap config {}", path.display());
        }
        Settings::resolve(file)
    }
}

/// Interval of the store reachability heartbeat.
const STORE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

/// Periodically probe the store with a no-op `HEALTH` request even when no
/// management or refresh request is issued. `probe()` goes through
/// `StoreClient`, so a closed connection is detected and reconnected here
/// independently of callers.
fn spawn_store_heartbeat(store: Arc<StoreClient>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(STORE_HEARTBEAT_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick completes immediately; startup already connected.
        ticker.tick().await;
        let mut last_ok: Option<bool> = None;
        loop {
            ticker.tick().await;
            match store.probe().await {
                Ok(()) => {
                    if last_ok == Some(false) {
                        eprintln!("cvproxyd: store heartbeat recovered");
                    }
                    last_ok = Some(true);
                }
                Err(e) => {
                    if last_ok != Some(false) {
                        eprintln!("cvproxyd: store heartbeat failed: {e}");
                    }
                    last_ok = Some(false);
                }
            }
        }
    });
}

fn main() -> Result<()> {
    // Single compiled-in provider for rustls when only `ring` is enabled.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run_daemon(args),
        Command::UninstallCapture(args) => {
            let settings = args.settings()?;
            let _lock = capture::lock(&lock_path(&settings, "capture.lock"))
                .context("lock capture rules")?;
            capture::uninstall(&Iptables).context("uninstall netfilter capture rules")?;
            eprintln!("cvproxyd: capture rules removed");
            Ok(())
        }
    }
}

#[tokio::main]
async fn run_daemon(args: RunArgs) -> Result<()> {
    log::init(log::Level::Info);
    // Bootstrap parameters are resolved before the lock and before the vault is
    // touched: a bad config file must fail without side effects.
    let settings = args.settings()?;
    // The daemon lock lives next to the management socket, so relocating the
    // runtime directory moves the socket and every lock file together.
    let _lock = DaemonLock::acquire(&lock_path(&settings, "cvproxyd.lock"))?;

    let store = Arc::new(
        StoreClient::connect_with_retry(
            &settings.store_socket,
            std::time::Duration::from_millis(settings.store_wait_ms),
        )
        .await
        .with_context(|| {
            format!(
                "cvstore not reachable at {} (start cvstore first)",
                settings.store_socket.display()
            )
        })?,
    );

    // Every credential in the vault; the optional seed file adds missing ones.
    let mut credentials = credential::load_credentials(&store).await?;
    if let Some(path) = settings.bootstrap_credentials_file.as_deref() {
        credential::apply_bootstrap_credentials(&store, &mut credentials, path).await?;
    }

    // The MITM CA is provisioned by the deployment and loaded from files.
    let (ca_material, ca_cert_file, ca_key_file) =
        match (&settings.ca_cert_file, &settings.ca_key_file) {
            (Some(cert), Some(key)) => (
                trust::load_ca(cert, key).context("load MITM CA")?,
                Some(cert.clone()),
                Some(key.clone()),
            ),
            (None, None) => bail!(
                "no MITM CA configured: set ca_cert_file and ca_key_file in the \
                 bootstrap config"
            ),
            _ => unreachable!("Settings::resolve enforces the pair"),
        };
    eprintln!(
        "cvproxyd: loaded {} credential(s), CA configured",
        credentials.len()
    );

    // Transparent capture is the only data-plane ingress. The listen address is
    // a bootstrap input: the daemon reads it at startup and fails if the port
    // is taken. Capture parameters were validated while the bootstrap settings
    // were resolved; the rules are installed after every other fallible
    // startup step.
    let listen = settings.listen_transparent;
    let capture_cfg = settings.capture.as_ref();
    let transparent_listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind transparent listener {listen}"))?;

    // The MITM signer is process-scoped and independent of the credential
    // snapshot: build it once here and hand it to the data plane. The CA state
    // is retained only for management-plane reporting and validation.
    let mitm = Arc::new(trust::Mitm::new(&ca_material).context("build MITM signer")?);
    let ca_state = trust::CaState {
        ca: ca_material,
        cert_file: ca_cert_file,
        key_file: ca_key_file,
    };
    let rt = Runtime::build(credentials, settings.upstream_ca.clone()).context("build runtime")?;
    let shared = credential::shared(rt);

    let identity: Option<Arc<dyn SandboxIdentityLookup>> = if settings.user_isolation {
        let resolver = Arc::new(IdentityResolver::new_default());
        resolver.clone().spawn_refresh_loop();
        eprintln!("cvproxyd: data-plane user isolation enabled");
        Some(resolver)
    } else {
        None
    };

    spawn_store_heartbeat(store.clone());

    let refresh_gate = credential::RefreshGate::new();

    // Credentials can change outside this process: another node writing the
    // shared etcd authority, or another local process. Pull them periodically
    // and swap the snapshot atomically so the data plane never blocks on the
    // vault. A failed refresh keeps the last known-good snapshot.
    if settings.credential_refresh_ms > 0 {
        let store = store.clone();
        let shared = shared.clone();
        let refresh_gate = refresh_gate.clone();
        let every = std::time::Duration::from_millis(settings.credential_refresh_ms);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick completes immediately; startup already loaded.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(e) =
                    credential::refresh_credentials(&shared, &store, &refresh_gate).await
                {
                    eprintln!("cvproxyd: credential refresh failed: {e:#}");
                }
            }
        });
    }

    let ctx = Ctx::new(
        shared.clone(),
        store.clone(),
        listen.to_string(),
        refresh_gate,
    );
    // Bind before capture installation: a daemon without a management plane
    // must fail to start, not keep serving. The accept loop then runs as a
    // background task.
    let _management_task =
        admin::spawn_management_plane(&settings, ctx.clone(), Some(Arc::new(ca_state)))
            .context("management plane")?;

    // Netfilter capture rules are owned by the daemon: validate, install,
    // verify. A failure refuses startup. Normal exit (and unwinding) removes
    // them; a hard kill is cleaned up by the process reaper
    // (`cvproxyd-supervisor` or systemd `ExecStopPost`).
    //
    // The capture lock serializes this run against `uninstall-capture` and the
    // reaper. Declare it before the guard: Rust drops in reverse order, so the
    // guard removes the rules while the lock is still held.
    let _capture_lock = match capture_cfg {
        Some(_) => Some(
            capture::lock(&lock_path(&settings, "capture.lock")).context("lock capture rules")?,
        ),
        None => None,
    };
    let mut capture_guard = capture_cfg.map(|_| CaptureGuard::armed());
    if let Some(capture_cfg) = capture_cfg {
        capture::install(capture_cfg, &Iptables).context("install netfilter capture rules")?;
        let listen_port = capture_cfg.listen().port();
        for rule in capture_cfg.rules() {
            let target = match rule.mode() {
                CaptureMode::Redirect => format!("redirect -> :{listen_port}"),
                CaptureMode::Dnat => format!(
                    "dnat -> {}:{listen_port}",
                    rule.gateway().expect("validated dnat rule has a gateway")
                ),
            };
            eprintln!(
                "cvproxyd: capture rule {}: {} {} ports {:?} {target}",
                rule.name(),
                rule.interface(),
                rule.subnet(),
                rule.ports()
            );
        }
    } else {
        eprintln!(
            "cvproxyd: warning: bootstrap config has no capture section; \
             netfilter is unchanged and only redirected connections reach {listen}"
        );
    }

    eprintln!(
        "cvproxyd: transparent capture {listen}; store {}",
        settings.store_socket.display()
    );
    let plane = Arc::new(proxy::DataPlane::new(
        shared,
        Some(mitm),
        "transparent",
        identity,
    ));
    tokio::spawn(async move { ingress::run_transparent(transparent_listener, plane).await });

    shutdown_signal().await;
    if let Some(guard) = capture_guard.as_mut() {
        guard.cleanup();
    }
    eprintln!("cvproxyd: shutting down");
    Ok(())
}

/// Removes the capture rules when the daemon exits.
///
/// Armed only when this run has a capture section. `Drop` covers early returns
/// and unwinding panics; `cleanup` is called explicitly on the normal shutdown
/// path. A hard kill (SIGKILL/OOM/segfault, or `process::exit`) bypasses this
/// guard and is covered by the process reaper.
struct CaptureGuard {
    active: bool,
}

impl CaptureGuard {
    fn armed() -> CaptureGuard {
        CaptureGuard { active: true }
    }

    fn cleanup(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        match capture::uninstall(&Iptables) {
            Ok(()) => eprintln!("cvproxyd: capture rules removed"),
            Err(e) => eprintln!("cvproxyd: failed to remove capture rules: {e:#}"),
        }
    }
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
}

/// Runtime lock files are derived from the management socket path, so a
/// relocated runtime directory moves the socket and locks together.
fn lock_path(settings: &Settings, name: &str) -> PathBuf {
    settings.mgmt_socket.with_file_name(name)
}

/// `flock` on the daemon lock; a second daemon exits before touching the
/// store.
struct DaemonLock {
    _file: std::fs::File,
}

impl DaemonLock {
    fn acquire(path: &Path) -> Result<DaemonLock> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!(
                "another cvproxyd is running (lock {} is held)",
                path.display()
            );
        }
        Ok(DaemonLock { _file: file })
    }
}
