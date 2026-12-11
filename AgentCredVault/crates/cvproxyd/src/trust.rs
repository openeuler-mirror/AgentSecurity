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
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, KeyPair, SanType, SerialNumber,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Upper bound for the per-host leaf certificate cache. SNI is client
/// controlled, so an unbounded cache would let a peer grow daemon memory.
const MAX_CACHED_LEAFS: usize = 1024;

/// The CA private key as loaded from the wrapped container (PKCS#8 DER).
#[derive(Clone)]
pub struct CaMaterial {
    pub cert: String,
    pub key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for CaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaMaterial")
            .field("cert", &self.cert)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// CA material plus the provisioned file paths, when the CA came from files.
/// The private key is never exposed through the management plane.
#[derive(Clone)]
pub struct CaState {
    pub ca: CaMaterial,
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

struct MitmMaterial {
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
    ca: Arc<Mutex<MitmMaterial>>,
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
    pub fn new(ca: &CaMaterial) -> Result<Mitm> {
        let (ca_cert, ca_key) = parse_ca(ca)?;
        let leaf_key = KeyPair::generate().context("generate process-wide leaf key")?;
        let leaf_signing_key = signing_key_for(&leaf_key)?;
        Ok(Mitm {
            ca: Arc::new(Mutex::new(MitmMaterial {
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
    ca: Arc<Mutex<MitmMaterial>>,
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
    ca: &Arc<Mutex<MitmMaterial>>,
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

fn sign_leaf(ca: &Arc<Mutex<MitmMaterial>>, target: &str) -> Option<Arc<CertifiedKey>> {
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

fn parse_ca(ca: &CaMaterial) -> Result<(Certificate, KeyPair)> {
    let ca_params = CertificateParams::from_ca_cert_pem(&ca.cert)
        .context("parse CA certificate from the daemon configuration")?;
    let ca_key = parse_pkcs8_key(&ca.key)?;
    verify_key_matches_cert(&ca.cert, &ca_key)?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("rebuild CA issuer params")?;
    Ok((ca_cert, ca_key))
}

/// Rejects a certificate/private-key pair that does not belong together. This
/// is checked at startup so a deployment mistake fails closed instead of
/// producing leaves the agents cannot validate.
fn verify_key_matches_cert(cert_pem: &str, key: &KeyPair) -> Result<()> {
    let mut pem = cert_pem.as_bytes();
    let der = rustls_pemfile::certs(&mut pem)
        .next()
        .transpose()
        .context("parse CA certificate PEM")?
        .context("CA certificate PEM contains no certificate")?;
    let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow::anyhow!("parse CA certificate: {e}"))?;
    if parsed.tbs_certificate.subject_pki.raw != key.public_key_der().as_slice() {
        bail!("CA certificate does not match the CA private key");
    }
    Ok(())
}

/// The wrapped container carries PKCS#8 DER with no algorithm label. Try the
/// two curves `generate-ca.sh` can produce.
fn parse_pkcs8_key(der: &[u8]) -> Result<KeyPair> {
    let der = Zeroizing::new(der.to_vec());
    let pkcs8 = PrivatePkcs8KeyDer::from(der.as_slice());
    for alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384] {
        if let Ok(key) = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, alg) {
            return Ok(key);
        }
    }
    bail!("parse wrapped CA key: not an ECDSA P-256/P-384 PKCS#8 key")
}

fn signing_key_for(key: &KeyPair) -> Result<Arc<dyn SigningKey>> {
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
    rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key_der))
        .context("build leaf signer")
}

/// Loads the MITM CA from provisioned files.
///
/// The certificate is public material. `ca_key_file` must be the wrapped
/// container produced by `cvctl ca generate`; plaintext PEM is rejected.
pub fn load_ca(cert_path: &Path, key_path: &Path) -> Result<CaMaterial> {
    let cert = read_public_pem(cert_path, "CA certificate")?;
    if !cert.contains("BEGIN CERTIFICATE") {
        bail!(
            "CA certificate {} is not a PEM certificate",
            cert_path.display()
        );
    }
    let key = ca_key::load_ca_key(key_path)?;
    let ca = CaMaterial { cert, key };
    // Parse the material here; the process-wide leaf key and signer are built
    // by `Mitm::new` when the daemon assembles its runtime.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_material(key: &KeyPair) -> CaMaterial {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("certificate params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(key).expect("self-signed CA");
        CaMaterial {
            cert: cert.pem(),
            key: Zeroizing::new(key.serialize_der()),
        }
    }

    #[test]
    fn matching_cert_and_key_are_accepted() {
        let key = KeyPair::generate().expect("key");
        parse_ca(&ca_material(&key)).expect("matching pair");
    }

    #[test]
    fn mismatched_cert_and_key_are_rejected() {
        let cert_key = KeyPair::generate().expect("cert key");
        let other_key = KeyPair::generate().expect("other key");
        let mut material = ca_material(&cert_key);
        material.key = Zeroizing::new(other_key.serialize_der());
        let error = match parse_ca(&material) {
            Ok(_) => panic!("mismatched cert/key must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("does not match"),
            "unexpected error: {error}"
        );
    }
}
