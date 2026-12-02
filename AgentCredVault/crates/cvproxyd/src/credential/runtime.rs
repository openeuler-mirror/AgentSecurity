//! Immutable runtime snapshot and its construction.
//!
//! Data-plane tasks clone the `Arc<Runtime>` they need; the management plane
//! builds a complete replacement and swaps it under the write lock.
//! No lock is held while serving a request.
//!
//! The snapshot holds credential state and the resources derived from it (the
//! registry and the origin TLS configuration). The MITM signer is process
//! scoped and owned by the data plane, and the daemon's own configuration file
//! is not part of the snapshot.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use tokio::sync::RwLock;

use super::model::CredentialSet;
use super::registry::Registry;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ResBody = BoxBody<Bytes, BoxError>;

pub struct Runtime {
    /// Keyed by fakecred.
    pub credentials: CredentialSet,
    pub registry: Registry,
    pub upstream_tls: Arc<rustls::ClientConfig>,
}

pub type Shared = Arc<RwLock<Arc<Runtime>>>;

impl Runtime {
    /// Builds a complete snapshot. Construction performs no IPC and does not
    /// read the daemon configuration file. The MITM signer is process-scoped
    /// and supplied separately to the data plane, not stored here.
    pub fn build(credentials: CredentialSet, upstream_ca: Option<PathBuf>) -> Result<Runtime> {
        credentials
            .validate()
            .context("credential validation failed")?;

        let registry = Registry::build(&credentials).context("build registry")?;
        let upstream_tls =
            Arc::new(build_upstream_tls(upstream_ca.as_deref()).context("build upstream TLS")?);

        Ok(Runtime {
            credentials,
            registry,
            upstream_tls,
        })
    }

    /// Builds a replacement snapshot with new credentials while reusing the
    /// origin TLS configuration. The MITM signer is process-scoped and is not
    /// part of the snapshot.
    pub fn with_credentials(&self, credentials: CredentialSet) -> Result<Runtime> {
        credentials
            .validate()
            .context("credential validation failed")?;
        let registry = Registry::build(&credentials).context("build registry")?;
        Ok(Runtime {
            credentials,
            registry,
            upstream_tls: self.upstream_tls.clone(),
        })
    }
}

/// Build the shared cell from a complete runtime.
pub fn shared(runtime: Runtime) -> Shared {
    Arc::new(RwLock::new(Arc::new(runtime)))
}

pub async fn snapshot(shared: &Shared) -> Arc<Runtime> {
    shared.read().await.clone()
}

fn build_root_store(upstream_ca: Option<&Path>) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Test-only trust injection, from the bootstrap config's `upstream_ca`.
    // Production omits it and uses the standard roots only.
    if let Some(ca_path) = upstream_ca {
        let display = ca_path.display();
        let pem = std::fs::read(ca_path).with_context(|| format!("read test CA {display}"))?;
        for cert in rustls_pemfile::certs(&mut &pem[..]) {
            roots.add(cert?)?;
        }
    }
    Ok(roots)
}

/// Origin TLS for the transparent path. ALPN is pinned to `http/1.1`;
/// certificate verification is never disabled.
fn build_upstream_tls(upstream_ca: Option<&Path>) -> Result<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(build_root_store(upstream_ca)?)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}
