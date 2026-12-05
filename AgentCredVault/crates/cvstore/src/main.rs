//! cvstore binary: `cvstore run`.
//!
//! Defaults: `/run/cvstore/store.sock` and a data directory owned by the
//! vault uid.
//! The environment variables are test-only overrides; production hosts use the
//! defaults from the systemd unit.

// cvstore is a binary-only crate now. Some backend/protocol items are part of
// the CSIP contract or kept for symmetry even when no current call path
// constructs them.
#![allow(dead_code)]

mod backend;
mod server;
mod store;

use std::path::PathBuf;
use std::sync::Arc;

#[allow(unused_imports)]
use anyhow::Context;
use clap::{Parser, Subcommand};

use crate::server::ServerConfig;
use crate::store::Store;

#[derive(Parser)]
#[command(
    name = "cvstore",
    about = "credential vault (storage + release condition)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the AF_UNIX store socket.
    Run(RunArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// AF_UNIX socket to bind.
    #[arg(long, default_value = "/run/cvstore/store.sock")]
    socket: PathBuf,
    /// Backend root/data directory (created 0700 if missing by the file backend).
    #[arg(long, default_value = "/var/lib/cvstore")]
    data: PathBuf,
    /// Peer uid accepted on the socket. Defaults to the uid running cvstore.
    #[arg(long)]
    allow_uid: Option<u32>,
    /// Maximum concurrent client connections.
    #[arg(long, default_value_t = server::MAX_CONNECTIONS)]
    max_connections: usize,
    /// security_gateway backend: Python interpreter (backend-sg build only).
    #[arg(long, default_value = "/usr/bin/python3")]
    sg_python: PathBuf,
    /// security_gateway backend: bridge script (backend-sg build only).
    #[arg(long, default_value = "/opt/cvstore/lib/sgvaultd.py")]
    sg_script: PathBuf,
    /// security_gateway backend: Vault data directory (defaults to <data>/vault).
    #[arg(long)]
    sg_data_dir: Option<PathBuf>,
    /// security_gateway backend: run the child as this uid.
    #[arg(long)]
    sg_uid: Option<u32>,
    /// security_gateway backend: run the child as this gid.
    #[arg(long)]
    sg_gid: Option<u32>,
    /// security_gateway backend: readiness timeout in milliseconds.
    #[arg(long, default_value_t = 30000)]
    sg_ready_timeout_ms: u64,
    /// security_gateway backend: per-request timeout in milliseconds.
    #[arg(long, default_value_t = 60000)]
    sg_request_timeout_ms: u64,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(args),
    }
}

fn run(args: RunArgs) -> anyhow::Result<()> {
    #[cfg(all(
        feature = "backend-sg",
        not(any(feature = "backend-file", feature = "backend-sdf"))
    ))]
    let backend = {
        if args.sg_uid.is_some() != args.sg_gid.is_some() {
            anyhow::bail!("--sg-uid and --sg-gid must be set together");
        }
        let data_dir = args
            .sg_data_dir
            .clone()
            .unwrap_or_else(|| args.data.join("vault"));
        let cfg = backend::sg::SgConfig {
            python: args.sg_python.clone(),
            script: args.sg_script.clone(),
            data_dir,
            uid: args.sg_uid,
            gid: args.sg_gid,
            ready_timeout: std::time::Duration::from_millis(args.sg_ready_timeout_ms),
            request_timeout: std::time::Duration::from_millis(args.sg_request_timeout_ms),
        };
        backend::get_sg_backend(cfg)
            .map_err(|e| anyhow::anyhow!("open security_gateway backend: {e:?}"))?
    };

    #[cfg(not(all(
        feature = "backend-sg",
        not(any(feature = "backend-file", feature = "backend-sdf"))
    )))]
    let backend = backend::get_backend(&args.data)
        .with_context(|| format!("open backend at {}", args.data.display()))?;

    let store = Arc::new(Store::new(backend));
    let allow_uid = args.allow_uid.or_else(|| Some(unsafe { libc::geteuid() }));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        server::run(
            store,
            ServerConfig {
                socket: args.socket.clone(),
                allow_uid,
                max_connections: args.max_connections,
            },
        )
        .await
    })
}
