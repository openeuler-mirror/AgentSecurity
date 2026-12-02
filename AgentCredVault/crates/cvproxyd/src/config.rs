//! Configuration information: process bootstrap parameters and the daemon's
//! own persisted configuration. Business objects (credentials) do not live
//! here; they belong to [`crate::credential`].
//!
//! This file is the module's "header": the implementation modules are private
//! and the items below are the only reachable names.

mod capture;
mod daemon;
mod settings;

pub use capture::{CaptureConfig, CaptureFileConfig};
pub use daemon::{
    daemon_config_load_or_create, daemon_config_read, daemon_config_save, validate_daemon_config,
    CaMaterial, DaemonConfig, DAEMON_SCHEMA_VERSION,
};
pub use settings::{
    load, parse_listen, FileConfig, Settings, DEFAULT_CONFIG_FILE, DEFAULT_LISTEN_TRANSPARENT,
    DEFAULT_MGMT_MAX_BODY, DEFAULT_MGMT_SOCKET, DEFAULT_STORE_SOCKET, DEFAULT_STORE_WAIT_MS,
};
