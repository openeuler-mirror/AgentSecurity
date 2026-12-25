//! Audit line format. Values only: never header values, bodies or real
//! secrets. Fields are `key=value`; characters that would break the line are
//! percent-encoded.
//!
//! Each record is appended to `/var/log/credsvault/audit.log` (directory
//! `0700`, file `0600`) and also written to stderr, so the deploy log and
//! journal retain the record even if the file sink is unavailable.
//! `CREDSVAULT_AUDIT_LOG` overrides the path for tests or redirected
//! deployments; if the file cannot be opened, records still go to stderr.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_AUDIT_LOG: &str = "/var/log/credsvault/audit.log";
const AUDIT_LOG_ENV: &str = "CREDSVAULT_AUDIT_LOG";

static AUDIT_FILE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub struct Audit<'a> {
    pub ingress: &'a str,
    pub protocol: &'a str,
    pub user_id: &'a str,
    pub user_name: &'a str,
    pub name: &'a str,
    pub fake_cred: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub decision: &'a str,
    pub sandbox_user: &'a str,
    pub sandbox_runtime: &'a str,
    pub sandbox_environment: &'a str,
    pub identity_source: &'a str,
    pub reason: &'a str,
}

pub fn audit(a: &Audit<'_>) {
    let line = format_line(a);
    // The file sink is best-effort; stderr is always written below.
    if let Ok(mut guard) = audit_file().lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{line}");
        }
    }
    eprintln!("{line}");
}

fn audit_file() -> &'static Mutex<Option<File>> {
    AUDIT_FILE.get_or_init(|| {
        let path = audit_log_path();
        let file = open_audit_log(&path);
        if file.is_none() {
            eprintln!(
                "audit: cannot open {}; audit records go to stderr only",
                path.display()
            );
        }
        Mutex::new(file)
    })
}

fn audit_log_path() -> PathBuf {
    std::env::var_os(AUDIT_LOG_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AUDIT_LOG))
}

fn open_audit_log(path: &Path) -> Option<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Some(file)
}

fn format_line(a: &Audit<'_>) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!(
        "audit ts={ts} ingress={} protocol={} user_id={} user_name={} name={} fake_cred={} host={} \
         method={} path={} status={} decision={} sandbox_user={} sandbox_runtime={} \
         sandbox_environment={} identity_source={} reason={}",
        encode(a.ingress),
        encode(a.protocol),
        encode(a.user_id),
        encode(a.user_name),
        encode(a.name),
        encode(a.fake_cred),
        encode(a.host),
        encode(a.method),
        encode(a.path),
        a.status,
        encode(a.decision),
        encode(a.sandbox_user),
        encode(a.sandbox_runtime),
        encode(a.sandbox_environment),
        encode(a.identity_source),
        encode(a.reason),
    )
}

fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_graphic() && b != b'=' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}
