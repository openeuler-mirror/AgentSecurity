//! Audit records and operational logging.
//!
//! Two distinct channels share this module:
//!
//! * `audit` — machine-readable, fixed-schema, security-relevant records.
//!   They are always emitted and are not filtered by the log level.
//! * `info!` / `debug!` — human-readable operational messages on **stdout**,
//!   filtered by [`Level`]. Each line carries an RFC3339 UTC timestamp, the
//!   level and the caller's function path.
//! * `warn!` / `error!` — the same format on **stderr**, so warnings and
//!   failures stay out of the main output stream.
//!
//! Under systemd, stdout is recorded with journal `PRIORITY=6` (info) and
//! stderr with `PRIORITY=4` (warning). This is a stream-level mapping: the
//! textual level does not change the journal priority.
//!
//! The level is process-global and initialized by the binary. Keeping the
//! level as a plain enum means this module does not depend on the config
//! module.
//!
//! `audit` and [`Audit`] are re-exported; the log macros are available as
//! `cvproxyd::log::{info,warn,error,debug}!` (and re-exported at the crate
//! root by `#[macro_export]`).

mod audit;

pub use audit::{audit, Audit};

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
        }
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// Sets the process-wide log level. Messages above it are dropped.
pub fn init(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Macro plumbing: writes one formatted event. Not part of the documented API.
#[doc(hidden)]
pub fn __write_event(level: Level, function: &'static str, args: fmt::Arguments<'_>) {
    if (level as u8) > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    // info/debug are the operational stream; warn/error stay on stderr so
    // systemd records them with the warning priority.
    match level {
        Level::Info | Level::Debug => {
            println!("{} {} {}: {args}", timestamp(), level.label(), function)
        }
        Level::Warn | Level::Error => {
            eprintln!("{} {} {}: {args}", timestamp(), level.label(), function)
        }
    }
}

fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "unknown-time".to_string())
}

/// Shared expansion for the level macros: captures the caller's function path
/// on stable Rust (there is no built-in `function_name!`).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_at {
    ($level:expr, $($arg:tt)*) => {{
        fn __log_here() {}
        fn __log_type<T>(_: T) -> &'static str {
            std::any::type_name::<T>()
        }
        let __log_name = __log_type(__log_here);
        let __log_name = __log_name
            .strip_suffix("::__log_here")
            .unwrap_or(__log_name);
        $crate::log::__write_event($level, __log_name, format_args!($($arg)*))
    }};
}

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => {
        $crate::__log_at!($crate::log::Level::Error, $($arg)*)
    };
}

#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => {
        $crate::__log_at!($crate::log::Level::Warn, $($arg)*)
    };
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => {
        $crate::__log_at!($crate::log::Level::Info, $($arg)*)
    };
}

#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => {
        $crate::__log_at!($crate::log::Level::Debug, $($arg)*)
    };
}

// Re-export the macros under `log::` so call sites can write
// `log::info!(...)` or `use crate::log::info;`.
pub use crate::{debug, error, info, warn};
