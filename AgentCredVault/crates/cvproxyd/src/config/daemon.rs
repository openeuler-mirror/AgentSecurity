//! The daemon's own configuration: schema, version migration and atomic
//! persistence. The CA is provisioned outside this file; the optional `ca`
//! field remains only for legacy inline material and is never written.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Version of the daemon's own configuration file.
pub const DAEMON_SCHEMA_VERSION: u32 = 2;
/// Earlier daemon configuration embedded the listener; it is read once (the
/// stored address is ignored) and rewritten at the current version.
const LEGACY_DAEMON_SCHEMA_VERSION: u32 = 1;

/// The daemon's own persisted configuration. Location and on-disk shape are
/// implementation details. Only the CA lives here: the listener is a bootstrap
/// input, so there is a single definition of where the daemon binds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    pub schema_version: u32,
    /// Present only after CA generation/rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<CaMaterial>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        DaemonConfig {
            schema_version: DAEMON_SCHEMA_VERSION,
            ca: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaMaterial {
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Deserialize)]
struct VersionProbe {
    #[serde(default)]
    schema_version: u32,
}

/// Version 1 shape: the listener was stored here. Read only to migrate.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDaemonConfigV1 {
    #[allow(dead_code)]
    schema_version: u32,
    #[serde(default)]
    server: Option<LegacyServerV1>,
    #[serde(default)]
    ca: Option<CaMaterial>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyServerV1 {
    #[serde(default)]
    listen_transparent: Option<String>,
}

/// Reads the daemon configuration. `Ok(None)` means the file does not exist.
/// A version-1 file is converted in memory; its stored listener is dropped
/// because the listener now comes from the bootstrap configuration.
pub fn daemon_config_read(path: &Path) -> Result<Option<DaemonConfig>> {
    Ok(read_migrating(path)?.map(|(config, _)| config))
}

/// Reads the configuration and reports the listener that a legacy file still
/// carries, so the caller can warn and persist the current shape.
fn read_migrating(path: &Path) -> Result<Option<(DaemonConfig, Option<String>)>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read daemon config {}", path.display())),
    };
    let probe: VersionProbe = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse daemon config {}", path.display()))?;
    let (config, legacy_listener) = match probe.schema_version {
        DAEMON_SCHEMA_VERSION => {
            let config: DaemonConfig = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse daemon config {}", path.display()))?;
            (config, None)
        }
        LEGACY_DAEMON_SCHEMA_VERSION => {
            let legacy: LegacyDaemonConfigV1 = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse daemon config {}", path.display()))?;
            let listener = legacy.server.and_then(|server| server.listen_transparent);
            (
                DaemonConfig {
                    schema_version: DAEMON_SCHEMA_VERSION,
                    ca: legacy.ca,
                },
                listener,
            )
        }
        other => bail!(
            "daemon config {}: unsupported schema_version {}",
            path.display(),
            other
        ),
    };
    validate_daemon_config(&config).with_context(|| format!("daemon config {}", path.display()))?;
    Ok(Some((config, legacy_listener)))
}

/// Reads the daemon configuration, writing the default skeleton when the file
/// is absent, and migrating a version-1 file forward. A corrupt or unreadable
/// file is fatal.
pub fn daemon_config_load_or_create(path: &Path) -> Result<DaemonConfig> {
    match read_migrating(path)? {
        Some((config, legacy_listener)) => {
            if let Some(listener) = legacy_listener {
                eprintln!(
                    "cvproxyd: daemon config {}: the stored listener {listener} is no longer \
                     used (listen_transparent is a bootstrap config input); rewriting the file",
                    path.display()
                );
                daemon_config_save(path, &config)?;
            }
            Ok(config)
        }
        None => {
            let config = DaemonConfig::default();
            daemon_config_save(path, &config)?;
            eprintln!(
                "cvproxyd: daemon config {} was missing; wrote the default skeleton",
                path.display()
            );
            Ok(config)
        }
    }
}

/// Atomically replaces the daemon configuration: same-directory temporary file,
/// `fsync`, `rename`. The file is `0600` and its directory `0700`.
pub fn daemon_config_save(path: &Path, config: &DaemonConfig) -> Result<()> {
    validate_daemon_config(config)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create daemon config directory {}", parent.display()))?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod daemon config directory {}", parent.display()))?;

    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(config).context("encode daemon config")?;
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("open daemon config temp file {}", tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod daemon config temp file {}", tmp.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("write daemon config temp file {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("sync daemon config temp file {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("replace daemon config {}", path.display()))?;
    // Durability of the rename itself. A failure here is not fatal: the new
    // file is already in place for this boot.
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn validate_daemon_config(config: &DaemonConfig) -> Result<()> {
    if config.schema_version != DAEMON_SCHEMA_VERSION {
        bail!(
            "unsupported daemon config schema_version {}",
            config.schema_version
        );
    }
    if let Some(ca) = &config.ca {
        if ca.cert.trim().is_empty() || ca.key.trim().is_empty() {
            bail!("daemon config ca.cert and ca.key must both be non-empty PEM");
        }
    }
    Ok(())
}
