//! Process bootstrap parameters.
//!
//! These are the settings the daemon needs *before* it can reach the vault:
//! the vault socket, the management socket, how long to wait for the vault,
//! the management body limit, and an optional extra trust root for the origin
//! (`upstream_ca`, test/demo only). They come from one JSON file; `--config`
//! only selects which file, and omitted fields fall back to built-in defaults.
//!
//! Scope is deliberately limited to bootstrap. The transparent listen address
//! and the provisioned CA file paths are deployment inputs and live here;
//! credentials are not inlined: they live in the vault (`data/<fake_cred>`),
//! and `deny_unknown_fields` keeps a misspelt `credentials` key from becoming
//! a silently ignored second source of truth. The optional
//! `bootstrap_credentials_file` names a separate seed file imported at startup;
//! cvstore remains the source of truth afterwards.
//! `capture` is accepted because deployment-specific netfilter parameters
//! (bridge, subnet, gateway) are inputs to the rules the daemon installs and
//! owns at startup.
//!
//! Precedence: bootstrap file > built-in default. The only command-line input
//! is `--config` (which file to read); no program reads environment variables.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use super::capture::{CaptureConfig, CaptureFileConfig};

pub const DEFAULT_STORE_SOCKET: &str = "/run/credsvault/store.sock";
pub const DEFAULT_MGMT_SOCKET: &str = "/run/credsvault/mgmt.sock";
pub const DEFAULT_STORE_WAIT_MS: u64 = 10_000;
/// Re-read the vault this often so credentials written elsewhere (another
/// node, another process) reach the data plane without a restart. `0`
/// disables the periodic refresh.
pub const DEFAULT_CREDENTIAL_REFRESH_MS: u64 = 10_000;
pub const DEFAULT_CONFIG_FILE: &str = "/etc/credsvault/cvproxyd.json";
pub const DEFAULT_MGMT_MAX_BODY: usize = 1024 * 1024;
/// The only data-plane ingress: transparent TLS capture.
pub const DEFAULT_LISTEN_TRANSPARENT: &str = "0.0.0.0:4100";

/// The on-disk shape. Every field is optional: an omitted field falls through
/// to the built-in default.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub store_socket: Option<PathBuf>,
    pub mgmt_socket: Option<PathBuf>,
    pub store_wait_ms: Option<u64>,
    /// How often the daemon re-reads every credential from cvstore. `0`
    /// disables the refresh (startup load only). This is a pull-based
    /// notification: cvstore does not push changes.
    pub credential_refresh_ms: Option<u64>,
    /// Test/demo only: PEM added to the origin trust store. Production omits it
    /// and verification uses `webpki_roots` alone.
    pub upstream_ca: Option<PathBuf>,
    /// MITM CA certificate, provisioned by the deployment.
    pub ca_cert_file: Option<PathBuf>,
    /// MITM CA private key, provisioned with restrictive permissions.
    pub ca_key_file: Option<PathBuf>,
    /// Maximum request body; larger requests get 413 without reading it.
    pub mgmt_max_body: Option<usize>,
    /// Transparent-capture listen address (`ip:port`). Omitted means the
    /// built-in default `0.0.0.0:4100`. Binding fails startup if the port is
    /// taken.
    pub listen_transparent: Option<String>,
    /// Deployment-specific netfilter inputs. The daemon installs the rules;
    /// omitting this section leaves netfilter untouched (the listener then
    /// accepts only explicitly redirected connections).
    pub capture: Option<CaptureFileConfig>,
    /// Optional JSON seed file of credentials imported at startup. The file
    /// must be regular, owned by the daemon uid, and have no group/other bits.
    /// Missing files are skipped with a warning; cvstore remains the source of
    /// truth after the import.
    pub bootstrap_credentials_file: Option<PathBuf>,
    /// Enable data-plane user isolation. Only one boolean knob is exposed;
    /// resolver paths/intervals are implementation details.
    pub user_isolation: Option<bool>,
}

/// Fully resolved bootstrap settings, with defaults already applied.
/// `capture` is validated here, not at install time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub store_socket: PathBuf,
    pub mgmt_socket: PathBuf,
    pub store_wait_ms: u64,
    pub credential_refresh_ms: u64,
    pub upstream_ca: Option<PathBuf>,
    pub ca_cert_file: Option<PathBuf>,
    pub ca_key_file: Option<PathBuf>,
    pub mgmt_max_body: usize,
    pub listen_transparent: SocketAddr,
    pub capture: Option<CaptureConfig>,
    pub bootstrap_credentials_file: Option<PathBuf>,
    pub user_isolation: bool,
}

impl Settings {
    pub fn resolve(file: FileConfig) -> Result<Settings> {
        let listen_transparent = match file.listen_transparent {
            Some(value) => parse_listen(&value, "listen_transparent")?,
            None => DEFAULT_LISTEN_TRANSPARENT
                .parse()
                .expect("built-in listen default is a valid address"),
        };
        let (ca_cert_file, ca_key_file) = (file.ca_cert_file, file.ca_key_file);
        if ca_cert_file.is_some() != ca_key_file.is_some() {
            anyhow::bail!("ca_cert_file and ca_key_file must be set together");
        }
        // Capture parameters are validated while the configuration is loaded,
        // so a bad interface/subnet/gateway fails before any socket is bound.
        let capture = match file.capture {
            Some(capture) => Some(
                CaptureConfig::from_file(capture, listen_transparent)
                    .context("capture configuration")?,
            ),
            None => None,
        };
        let store_socket = file
            .store_socket
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_SOCKET));
        let mgmt_socket = file
            .mgmt_socket
            .unwrap_or_else(|| PathBuf::from(DEFAULT_MGMT_SOCKET));
        // The management socket also anchors the runtime lock files, so a
        // relative path would put them in the process working directory.
        for (field, path) in [
            ("store_socket", store_socket.as_path()),
            ("mgmt_socket", mgmt_socket.as_path()),
        ] {
            if !path.is_absolute() {
                anyhow::bail!("{field} must be an absolute path: {}", path.display());
            }
            reject_dot_components(field, path)?;
        }
        if store_socket == mgmt_socket {
            anyhow::bail!("store_socket and mgmt_socket must differ");
        }
        Ok(Settings {
            store_socket,
            mgmt_socket,
            store_wait_ms: file.store_wait_ms.unwrap_or(DEFAULT_STORE_WAIT_MS),
            credential_refresh_ms: file
                .credential_refresh_ms
                .unwrap_or(DEFAULT_CREDENTIAL_REFRESH_MS),
            upstream_ca: file.upstream_ca,
            ca_cert_file,
            ca_key_file,
            mgmt_max_body: file.mgmt_max_body.unwrap_or(DEFAULT_MGMT_MAX_BODY),
            listen_transparent,
            capture,
            bootstrap_credentials_file: file.bootstrap_credentials_file,
            user_isolation: file.user_isolation.unwrap_or(false),
        })
    }
}

/// Rejects `.` and `..` path components before any path equality comparison.
///
/// `Path` equality already ignores redundant separators and `.` components,
/// but keeps `..`; rejecting both lexical special components keeps the socket
/// paths unambiguous without resolving symlinks or requiring the socket files
/// to exist yet.
fn reject_dot_components(field: &str, path: &Path) -> Result<()> {
    let Some(raw) = path.to_str() else {
        anyhow::bail!("{field} must be valid UTF-8: {}", path.display());
    };
    if raw
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        anyhow::bail!(
            "{field} must not contain '.' or '..' path components: {}",
            path.display()
        );
    }
    Ok(())
}

/// Parses an `ip:port` listener address. Used for the bootstrap listen address
/// and for the daemon's effective listener reported to the management plane.
pub fn parse_listen(value: &str, field: &str) -> Result<SocketAddr> {
    value
        .parse()
        .with_context(|| format!("{field} {value:?}: expected ip:port"))
}

/// Reads the config file.
///
/// `explicit` is the `--config` value. When it is given the file must exist
/// and parse — a typo must not silently fall back to defaults. When it is
/// absent, `default_path` is used only if it exists.
///
/// Returns the file contents and the path that was actually read (for the
/// startup log), so an operator can tell which file is in effect.
pub fn load(explicit: Option<&Path>, default_path: &Path) -> Result<(FileConfig, Option<PathBuf>)> {
    let (path, required) = match explicit {
        Some(path) => (path.to_path_buf(), true),
        None => (default_path.to_path_buf(), false),
    };
    if !required && !path.exists() {
        return Ok((FileConfig::default(), None));
    }
    let bytes =
        std::fs::read(&path).with_context(|| format!("read config file {}", path.display()))?;
    let file = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse config file {}", path.display()))?;
    Ok((file, Some(path)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn bootstrap_credentials_file_is_part_of_bootstrap_config() {
        let file: FileConfig = serde_json::from_str(
            r#"{"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"}"#,
        )
        .expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        assert_eq!(
            settings.bootstrap_credentials_file.as_deref(),
            Some(Path::new("/etc/credsvault/credentials.seed.json"))
        );
    }

    #[test]
    fn inline_credentials_are_still_rejected() {
        let err = serde_json::from_str::<FileConfig>(r#"{"credentials": [{"name": "x"}]}"#)
            .expect_err("inline credentials must be rejected");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn credential_refresh_defaults_to_ten_seconds() {
        let settings = Settings::resolve(FileConfig::default()).expect("resolve");
        assert_eq!(settings.credential_refresh_ms, 10_000);
        assert!(!settings.user_isolation);
    }

    #[test]
    fn user_isolation_is_parsed_as_single_boolean() {
        let file: FileConfig = serde_json::from_str(r#"{"user_isolation": true}"#).expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        assert!(settings.user_isolation);

        let file: FileConfig = serde_json::from_str(r#"{"user_isolation": false}"#).expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        assert!(!settings.user_isolation);

        let err = serde_json::from_str::<FileConfig>(r#"{"user_isolation": "yes"}"#)
            .expect_err("non-boolean user_isolation must be rejected");
        assert!(err.to_string().contains("invalid type"));
    }

    #[test]
    fn credential_refresh_can_be_disabled() {
        let file: FileConfig =
            serde_json::from_str(r#"{"credential_refresh_ms": 0}"#).expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        assert_eq!(settings.credential_refresh_ms, 0);
    }

    #[test]
    fn capture_rules_in_bootstrap_config_resolve() {
        let file: FileConfig = serde_json::from_str(
            r#"{
                "listen_transparent": "0.0.0.0:4100",
                "capture": {"rules": [
                    {"name": "bwrap", "interface": "jwbH+", "subnet": "100.64.0.0/10",
                     "mode": "redirect", "ports": [443]},
                    {"name": "gvisor", "interface": "sandbox0", "subnet": "10.88.0.0/22",
                     "mode": "dnat", "gateway": "10.88.0.1"}
                ]}
            }"#,
        )
        .expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        let capture = settings.capture.expect("capture");
        assert_eq!(capture.rules().len(), 2);
        assert_eq!(capture.rules()[0].name(), "bwrap");
        assert_eq!(capture.rules()[1].name(), "gvisor");
    }

    #[test]
    fn socket_paths_with_dot_components_are_rejected() {
        for (store, mgmt) in [
            ("/run/credsvault/store.sock", "/run/./credsvault/mgmt.sock"),
            (
                "/run/credsvault/store.sock",
                "/run/../run/credsvault/store.sock",
            ),
            (
                "/run/credsvault/../credsvault/store.sock",
                "/run/credsvault/mgmt.sock",
            ),
        ] {
            let file: FileConfig = serde_json::from_value(serde_json::json!({
                "store_socket": store,
                "mgmt_socket": mgmt,
            }))
            .expect("parse");
            let err = Settings::resolve(file).expect_err("dot component must be rejected");
            assert!(
                err.to_string()
                    .contains("must not contain '.' or '..' path components"),
                "{err}"
            );
        }
    }

    #[test]
    fn equal_socket_paths_are_rejected_after_path_normalization() {
        let file: FileConfig = serde_json::from_str(
            r#"{
                "store_socket": "/run/credsvault/store.sock",
                "mgmt_socket": "/run//credsvault/store.sock"
            }"#,
        )
        .expect("parse");
        let err = Settings::resolve(file).expect_err("equal paths must be rejected");
        assert!(
            err.to_string()
                .contains("store_socket and mgmt_socket must differ"),
            "{err}"
        );
    }

    #[test]
    fn distinct_clean_socket_paths_are_accepted() {
        let file: FileConfig = serde_json::from_str(
            r#"{
                "store_socket": "/run/credsvault/store.sock",
                "mgmt_socket": "/run/credsvault/mgmt.sock"
            }"#,
        )
        .expect("parse");
        let settings = Settings::resolve(file).expect("resolve");
        assert_eq!(
            settings.store_socket,
            std::path::PathBuf::from("/run/credsvault/store.sock")
        );
        assert_eq!(
            settings.mgmt_socket,
            std::path::PathBuf::from("/run/credsvault/mgmt.sock")
        );
    }
}
