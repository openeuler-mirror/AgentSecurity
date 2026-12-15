//! cvstore binary: `cvstore run`.
//!
//! Defaults: `/run/credsvault/store.sock` and a data directory owned by the
//! vault uid. Runtime behavior comes from CLI flags and the `--config` file;
//! cvstore does not consult environment variables.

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
use serde::Deserialize;
use serde_json::Value;

use crate::server::ServerConfig;
use crate::store::Store;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CvstoreConfig {
    backend: String,
    backend_config: Value,
}

#[derive(Parser)]
#[command(
    name = "cvstore",
    about = "credential vault (storage + release condition)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Build-time sync token embedded by build.rs.
const SYNC_TOKEN: &str = env!("CREDSVAULT_SYNC_TOKEN");

#[derive(Subcommand)]
enum Command {
    /// Serve the AF_UNIX store socket.
    Run(RunArgs),
    /// Print the build-time sync token (used by trust-bootstrap.py).
    SyncToken,
}

#[derive(clap::Args)]
struct RunArgs {
    /// AF_UNIX socket to bind.
    #[arg(long, default_value = "/run/credsvault/store.sock")]
    socket: PathBuf,
    /// Peer uid accepted on the socket. Defaults to the uid running cvstore.
    #[arg(long)]
    allow_uid: Option<u32>,
    /// Maximum concurrent client connections.
    #[arg(long, default_value_t = server::MAX_CONNECTIONS)]
    max_connections: usize,
    /// JSON backend configuration; selects the backend and passes its object.
    #[arg(long)]
    config: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(args),
        Command::SyncToken => {
            println!("{}", SYNC_TOKEN);
            Ok(())
        }
    }
}

fn run(args: RunArgs) -> anyhow::Result<()> {
    let bytes = std::fs::read(&args.config)
        .with_context(|| format!("read cvstore config {}", args.config.display()))?;
    let config: CvstoreConfig = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse cvstore config {}", args.config.display()))?;
    let backend = backend::get_backend(&config.backend, config.backend_config)?;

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
