//! cvproxyd — credential-isolation daemon.
//!
//! Eight functional modules plus the binary entry point:
//!
//! * `ingress`    — transparent TCP data entry (`SO_ORIGINAL_DST`).
//! * `admin`      — management entry (`mgmt.sock`, HTTP/JSON).
//! * `credential` — credential model, runtime snapshot, CRUD, vault client.
//! * `proxy`      — downstream/upstream TLS, discovery, rewriting, forwarding.
//! * `trust`      — local CA and per-target leaf issuance.
//! * `config`     — process bootstrap parameters and the daemon's own config.
//! * `capture`    — netfilter capture rule lifecycle.
//! * `log`        — audit records and operational logging.
//!
//! The binary is the only composition root; modules share state through the
//! credential runtime snapshot, never through direct control-plane calls from
//! the data plane.

pub mod admin;
pub mod capture;
pub mod config;
pub mod credential;
pub mod ingress;
pub mod log;
pub mod proxy;
pub mod trust;
