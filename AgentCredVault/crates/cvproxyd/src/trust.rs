//! Trust material: the local CA is provisioned by the deployment and loaded
//! from disk. A single leaf key pair is generated when the process starts; the
//! first handshake for each target host signs and caches a leaf certificate for
//! that host.
//!
//! Target selection happens in the cert resolver: a DNS SNI is used as a DNS
//! SAN, no SNI falls back to the `SO_ORIGINAL_DST` IP as an IP SAN, and an SNI
//! that is an IP literal is certified as an IP SAN. The proxy validates the
//! SNI/original-destination relationship after the handshake.

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, KeyPair, SanType, SerialNumber,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

/// Upper bound for the per-host leaf certificate cache. SNI is client
/// controlled, so an unbounded cache would let a peer grow daemon memory.
const MAX_CACHED_LEAFS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaPem {
    pub cert: String,
    pub key: String,
}

/// CA material plus the provisioned file paths, when the CA came from files.
/// The private key is never exposed through the management plane.
#[derive(Clone)]
pub struct CaState {
    pub ca: CaPem,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

impl CaState {
    /// Re-checks the CA exactly as startup did: provisioned files are reloaded;
    /// an inline CA is re-parsed and a temporary signer is built.
    pub fn validate(&self) -> Result<()> {
        match (&self.cert_file, &self.key_file) {
            (Some(cert), Some(key)) => {
                load_ca(cert, key)?;
            }
            _ => {
                Mitm::new(&self.ca)?;
            }
        }
        Ok(())
    }
}

struct CaMaterial {
    /// rcgen's `signed_by` uses the issuer params and key; the issuer's own
    /// signature is not recomputed.
    cert: Certificate,
    key: KeyPair,
    /// Process-wide leaf key. The corresponding signer is kept alongside it so
    /// per-host certificates only need CA signing, not key generation.
    leaf_key: KeyPair,
    leaf_signing_key: Arc<dyn SigningKey>,
}

/// A loaded CA that can mint per-connection acceptors and caches one leaf
/// certificate per target host.
pub struct Mitm {
    ca: Arc<Mutex<CaMaterial>>,
    /// Keyed by the normalized target (SNI or fallback IP). The leaf signing
    /// key is process-wide, so entries differ only in certificate/SAN/serial.
    cache: Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>,
}

impl std::fmt::Debug for Mitm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mitm")
    }
}

impl Mitm {
    pub fn new(ca: &CaPem) -> Result<Mitm> {
        let (ca_cert, ca_key) = parse_ca(ca)?;
        let leaf_key = KeyPair::generate().context("generate process-wide leaf key")?;
        let leaf_signing_key = signing_key_for(&leaf_key)?;
        Ok(Mitm {
            ca: Arc::new(Mutex::new(CaMaterial {
                cert: ca_cert,
                key: ca_key,
                leaf_key,
                leaf_signing_key,
            })),
            cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Builds the server config for one accepted connection. `fallback` is the
    /// original destination IP, used when the ClientHello carries no SNI.
    pub fn acceptor(&self, fallback: Option<IpAddr>) -> TlsAcceptor {
        let resolver = TargetResolver {
            ca: self.ca.clone(),
            cache: self.cache.clone(),
            fallback,
        };
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsAcceptor::from(Arc::new(cfg))
    }
}

struct TargetResolver {
    ca: Arc<Mutex<CaMaterial>>,
    cache: Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>,
    fallback: Option<IpAddr>,
}

impl std::fmt::Debug for TargetResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TargetResolver")
    }
}

impl ResolvesServerCert for TargetResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let target = match hello.server_name() {
            Some(sni) if !sni.is_empty() => sni.to_ascii_lowercase(),
            _ => self.fallback?.to_string(),
        };
        cached_leaf(&self.ca, &self.cache, &target)
    }
}

/// Returns the cached leaf for `target`, or signs one and inserts it into the
/// bounded cache. The lock is released while signing so a slow signer cannot
/// block other handshakes.
fn cached_leaf(
    ca: &Arc<Mutex<CaMaterial>>,
    cache: &Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>,
    target: &str,
) -> Option<Arc<CertifiedKey>> {
    if let Some(leaf) = cache
        .lock()
        .ok()
        .and_then(|cache| cache.get(target).cloned())
    {
        return Some(leaf);
    }

    let leaf = sign_leaf(ca, target)?;

    if let Ok(mut cache) = cache.lock() {
        if cache.len() >= MAX_CACHED_LEAFS {
            // SNI is client controlled; dropping the cache keeps memory bounded
            // at the cost of re-signing on the next hit.
            cache.clear();
        }
        cache.insert(target.to_string(), leaf.clone());
    }
    Some(leaf)
}

fn sign_leaf(ca: &Arc<Mutex<CaMaterial>>, target: &str) -> Option<Arc<CertifiedKey>> {
    let mut params = match target.parse::<IpAddr>() {
        Ok(ip) => {
            let mut params = CertificateParams::new(Vec::<String>::new()).ok()?;
            params.subject_alt_names.push(SanType::IpAddress(ip));
            params
        }
        Err(_) => {
            if target.is_empty() || target.contains('/') {
                return None;
            }
            CertificateParams::new(vec![target.to_string()]).ok()?
        }
    };
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, target);
    params.use_authority_key_identifier_extension = true;
    // The leaf key is process-wide, so rcgen's default serial (derived from the
    // public key) would repeat across hosts. Use a fresh UUID v7 instead.
    params.serial_number = Some(unique_serial());

    let (leaf, signing_key) = {
        let ca = ca.lock().ok()?;
        let leaf = params.signed_by(&ca.leaf_key, &ca.cert, &ca.key).ok()?;
        (leaf, ca.leaf_signing_key.clone())
    };
    Some(Arc::new(CertifiedKey::new(
        vec![leaf.der().clone()],
        signing_key,
    )))
}

fn unique_serial() -> SerialNumber {
    let mut bytes = Uuid::now_v7().into_bytes();
    // X.509 serial numbers are positive integers; keep the high bit clear.
    bytes[0] &= 0x7f;
    SerialNumber::from_slice(&bytes)
}

fn parse_ca(ca: &CaPem) -> Result<(Certificate, KeyPair)> {
    let ca_params = CertificateParams::from_ca_cert_pem(&ca.cert)
        .context("parse CA certificate from the daemon configuration")?;
    let ca_key =
        KeyPair::from_pem(&ca.key).context("parse CA key from the daemon configuration")?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("rebuild CA issuer params")?;
    Ok((ca_cert, ca_key))
}

fn signing_key_for(key: &KeyPair) -> Result<Arc<dyn SigningKey>> {
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
    rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key_der))
        .context("build leaf signer")
}

/// Loads the MITM CA from provisioned files.
///
/// The certificate is public material. The private key must be a regular file
/// owned by the daemon's euid with no group/world access (`0600`); symlinks are
/// refused. Both files must parse; `Mitm::new` builds the process-wide leaf
/// signer when the daemon assembles its runtime.
pub fn load_ca(cert_path: &Path, key_path: &Path) -> Result<CaPem> {
    let cert = read_public_pem(cert_path, "CA certificate")?;
    let key = read_private_pem(key_path, "CA private key")?;
    if !cert.contains("BEGIN CERTIFICATE") {
        bail!(
            "CA certificate {} is not a PEM certificate",
            cert_path.display()
        );
    }
    if !key.contains("PRIVATE KEY") {
        bail!(
            "CA private key {} is not a PEM private key",
            key_path.display()
        );
    }
    let ca = CaPem { cert, key };
    // Parse both files here; the process-wide leaf key and signer are built by
    // `Mitm::new` when the daemon assembles its runtime.
    parse_ca(&ca).context("validate CA material")?;
    Ok(ca)
}

fn read_public_pem(path: &Path, role: &str) -> Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {role} {}", path.display()))?;
    let md = file
        .metadata()
        .with_context(|| format!("stat {role} {}", path.display()))?;
    if !md.is_file() {
        bail!("{role} {} is not a regular file", path.display());
    }
    let mut text = String::new();
    let mut reader = file.take(1024 * 1024);
    reader
        .read_to_string(&mut text)
        .with_context(|| format!("read {role} {}", path.display()))?;
    if text.trim().is_empty() {
        bail!("{role} {} is empty", path.display());
    }
    Ok(text)
}

fn read_private_pem(path: &Path, role: &str) -> Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {role} {}", path.display()))?;
    let md = file
        .metadata()
        .with_context(|| format!("stat {role} {}", path.display()))?;
    if !md.is_file() {
        bail!("{role} {} is not a regular file", path.display());
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        bail!(
            "{role} {}: owner uid {} is not the daemon uid {}",
            path.display(),
            md.uid(),
            euid
        );
    }
    if md.mode() & 0o077 != 0 {
        bail!(
            "{role} {}: mode {:o} is group/world accessible; expected 0600",
            path.display(),
            md.mode() & 0o7777
        );
    }
    let mut text = String::new();
    let mut reader = file.take(1024 * 1024);
    reader
        .read_to_string(&mut text)
        .with_context(|| format!("read {role} {}", path.display()))?;
    if text.trim().is_empty() {
        bail!("{role} {} is empty", path.display());
    }
    Ok(text)
}
