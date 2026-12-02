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
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(args),
    }
}

fn run(args: RunArgs) -> anyhow::Result<()> {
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
