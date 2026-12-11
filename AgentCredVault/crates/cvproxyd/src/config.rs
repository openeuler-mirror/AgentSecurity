//! Configuration information: process bootstrap parameters. Business objects
//! (credentials) do not live here; they belong to [`crate::credential`].
//!
//! This file is the module's "header": the implementation modules are private
//! and the items below are the only reachable names.

mod capture;
mod settings;

pub use capture::{CaptureConfig, CaptureFileConfig, CaptureMode, CaptureRule};
pub use settings::{
    load, parse_listen, FileConfig, Settings, DEFAULT_CONFIG_FILE, DEFAULT_LISTEN_TRANSPARENT,
    DEFAULT_MGMT_MAX_BODY, DEFAULT_MGMT_SOCKET, DEFAULT_STORE_SOCKET, DEFAULT_STORE_WAIT_MS,
};
