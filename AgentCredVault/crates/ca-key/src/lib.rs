//! MITM CA private key at rest: a multi-shard-wrapped PKCS#8 key.
//!
//! The deployment provisions the CA certificate as public PEM. The private
//! key is stored as a JSON container whose payload is AES-256-GCM encrypted
//! under a KEK derived from two random shards and one compiled-in domain
//! separator:
//!
//! ```text
//! S1 (1.bin, sibling of the container)  XOR
//! S2 (2.bin, fixed under /etc/credsvault) XOR
//! S3 (compiled-in constant)
//!     -> PBKDF2-HMAC-SHA256 -> KEK(32B) -> AES-256-GCM(PKCS#8 DER)
//! ```
//!
//! The container is self-identifying (`format` + `version`), so the file keeps
//! the historical `ca.key` name. `cvctl ca generate` creates the key pair,
//! certificate, shards and container; `cvproxyd` only loads and unwraps it.
//! Plaintext PEM is not accepted at runtime.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use time::{Duration as TimeDuration, OffsetDateTime};
use zeroize::Zeroizing;

/// S1 is the container's sibling file. The name is deliberately positional:
/// the container identifies the key set; the shard is just its first half.
pub const S1_NAME: &str = "1.bin";

/// Directory that holds the S2 shard by default.
pub const S2_DIR: &str = "/var/lib/credsvault";
/// Fixed S2 file name inside [`S2_DIR`].
pub const S2_NAME: &str = "2.bin";
/// Default full S2 path, used by the daemon.
pub const S2_PATH: &str = "/var/lib/credsvault/2.bin";

const FORMAT: &str = "agentcredsvault-ca-key-wrap";
const VERSION: u32 = 1;
const KDF: &str = "pbkdf2-hmac-sha256";
const CIPHER: &str = "aes-256-gcm";
const DEFAULT_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const SHARD_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_CONTAINER: u64 = 64 * 1024;

/// The compiled-in third shard. It is public domain separation, not a secret.
const S3_SHARD: [u8; SHARD_LEN] = *b"AgentCredVault-CA-KeyWrap-S3-v1!";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedCaKey {
    format: String,
    version: u32,
    kdf: String,
    iterations: u32,
    salt: String,
    cipher: String,
    nonce: String,
    ciphertext: String,
    tag: String,
}

impl WrappedCaKey {
    fn check(&self) -> Result<()> {
        if self.format != FORMAT {
            bail!("CA key container: unsupported format {:?}", self.format);
        }
        if self.version != VERSION {
            bail!("CA key container: unsupported version {}", self.version);
        }
        if self.kdf != KDF {
            bail!("CA key container: unsupported kdf {:?}", self.kdf);
        }
        if self.cipher != CIPHER {
            bail!("CA key container: unsupported cipher {:?}", self.cipher);
        }
        if !(1..=MAX_ITERATIONS).contains(&self.iterations) {
            bail!(
                "CA key container: iterations {} outside 1..={MAX_ITERATIONS}",
                self.iterations
            );
        }
        Ok(())
    }
}

/// Whether [`ensure_ca`] created a new CA or re-wrapped an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaOutcome {
    Generated,
    Rewrapped,
    Regenerated,
}

/// One-shot pipeline: if `out_dir/ca.key` does not exist, generate the key pair
/// and certificate and wrap them; if it exists, re-wrap the existing key under
/// fresh shards unless `new_key` forces a new CA key pair.
///
/// The private key never exists as a plaintext file.
pub fn ensure_ca(opts: &GenerateOptions<'_>) -> Result<CaOutcome> {
    if opts.force && opts.new_key {
        bail!("force and new_key are mutually exclusive");
    }
    let container = opts.out_dir.join("ca.key");
    let existed = container.exists();
    if existed && !opts.new_key {
        // Reuse the existing CA private key: only the shards and KEK are
        // replaced (rewrap), so the CA certificate and agent trust stay valid.
        if !opts.force {
            bail!("ca rewrap overwrites the CA key set; pass --oldkey");
        }
        rewrap_container_to(
            &container,
            None,
            Some(opts.s2_path),
            &container,
            opts.s2_path,
        )?;
        Ok(CaOutcome::Rewrapped)
    } else {
        let force = opts.force || opts.new_key;
        generate_ca(&GenerateOptions { force, ..*opts })?;
        if existed {
            Ok(CaOutcome::Regenerated)
        } else {
            Ok(CaOutcome::Generated)
        }
    }
}

/// Elliptic curve for the generated CA key.
#[derive(Debug, Clone, Copy)]
pub enum Curve {
    P256,
    P384,
}

/// Inputs for [`generate_ca`].
#[derive(Debug, Clone, Copy)]
pub struct GenerateOptions<'a> {
    pub out_dir: &'a Path,
    /// S2 destination; production passes [`S2_PATH`].
    pub s2_path: &'a Path,
    pub common_name: &'a str,
    pub days: u32,
    pub curve: Curve,
    pub force: bool,
    /// Force a new CA key pair and certificate instead of re-wrapping the
    /// existing one. Implies `force`.
    pub new_key: bool,
}

/// Generates the CA key pair and self-signed certificate in memory, wraps the
/// private key, and writes `ca.crt`, `ca.pem`, `ca.key`, `1.bin` and S2.
///
/// The private key never exists as a plaintext file.
fn generate_ca(opts: &GenerateOptions<'_>) -> Result<()> {
    validate_common_name(opts.common_name)?;
    if opts.days == 0 || opts.days > 36_500 {
        bail!("days must be 1..=36500");
    }
    ensure_owned_dir(opts.out_dir)?;

    let key = match opts.curve {
        Curve::P256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256),
        Curve::P384 => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384),
    }
    .context("generate CA key pair")?;

    let mut params =
        CertificateParams::new(Vec::<String>::new()).context("build CA certificate parameters")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, opts.common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + TimeDuration::days(i64::from(opts.days));
    let cert = params.self_signed(&key).context("sign CA certificate")?;

    let der = Zeroizing::new(key.serialize_der());
    let (container, s1, s2) = wrap_der(&der)?;
    let container_path = opts.out_dir.join("ca.key");
    let (s1_path, _) = shard_paths_with(&container_path, opts.s2_path)?;
    let cert_path = opts.out_dir.join("ca.crt");
    let pem_path = opts.out_dir.join("ca.pem");
    refuse_existing(
        &[
            &container_path,
            &s1_path,
            opts.s2_path,
            &cert_path,
            &pem_path,
        ],
        opts.force,
    )?;

    write_outputs(
        &container_path,
        opts.s2_path,
        &container,
        &s1,
        &s2,
        &der,
        opts.force,
    )?;

    let cert_pem = cert.pem();
    write_atomic_mode(&cert_path, cert_pem.as_bytes(), 0o644, opts.force)?;
    write_atomic_mode(&pem_path, cert_pem.as_bytes(), 0o644, opts.force)?;
    Ok(())
}

fn refuse_existing(paths: &[&Path], force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    for path in paths {
        if path.exists() {
            bail!(
                "{} already exists; back it up and pass --oldkey or --newkey to replace it",
                path.display()
            );
        }
    }
    Ok(())
}

fn validate_common_name(cn: &str) -> Result<()> {
    if cn.is_empty() || cn.len() > 64 {
        bail!("--cn must be 1..=64 bytes");
    }
    if cn.starts_with(' ') || cn.ends_with(' ') {
        bail!("--cn must not start or end with a space");
    }
    if !cn
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
    {
        bail!("--cn may contain only ASCII letters, digits, '.', '_', '-' and spaces");
    }
    Ok(())
}

fn ensure_owned_dir(dir: &Path) -> Result<()> {
    const SYSTEM_DIRS: &[&str] = &[
        "/", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/home",
    ];
    if SYSTEM_DIRS.iter().any(|system| dir == Path::new(system)) {
        bail!(
            "refusing to write the CA into system directory {}",
            dir.display()
        );
    }
    let created = !dir.exists();
    if created {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod {}", dir.display()))?;
    }
    let md = std::fs::symlink_metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        bail!("{} is not a real directory", dir.display());
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        bail!(
            "{}: owner uid {} is not the current uid {}",
            dir.display(),
            md.uid(),
            euid
        );
    }
    Ok(())
}

/// Paths derived from the container: S1 is its sibling, S2 is fixed.
fn shard_paths_with(container: &Path, s2: &Path) -> Result<(PathBuf, PathBuf)> {
    if !container.is_absolute() {
        bail!(
            "ca_key_file {} must be an absolute path",
            container.display()
        );
    }
    let parent = container
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .with_context(|| format!("ca_key_file {} has no parent", container.display()))?;
    Ok((parent.join(S1_NAME), s2.to_path_buf()))
}

/// Opens the wrapped container and returns the PKCS#8 DER. The file must be a
/// container; plaintext PEM is rejected with a pointer to `cvctl ca generate`.
pub fn load_ca_key(ca_key_file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    load_ca_key_with_s2(ca_key_file, Path::new(S2_PATH))
}

fn load_ca_key_with_s2(ca_key_file: &Path, s2_path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = read_secure(ca_key_file, MAX_CONTAINER)?;
    if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'-') {
        bail!(
            "CA private key {} is plaintext PEM; run `cvctl ca generate` first",
            ca_key_file.display()
        );
    }
    let container = parse_container(&bytes).with_context(|| {
        format!(
            "CA private key {} is not a wrapped container; run `cvctl ca generate`",
            ca_key_file.display()
        )
    })?;
    let (s1_path, _) = shard_paths_with(ca_key_file, s2_path)?;
    let s1 = read_shard(&s1_path)?;
    let s2 = read_shard(s2_path)?;
    unwrap_der(&container, &s1, &s2)
}

/// Test-only helper: wrap an existing PEM (used to build fixtures).
#[cfg(test)]
fn wrap_plaintext_key_to(key: &Path, out: &Path, s2_path: &Path, force: bool) -> Result<()> {
    let bytes = read_secure(key, MAX_CONTAINER)?;
    let pem = Zeroizing::new(
        String::from_utf8(bytes).context("plaintext CA private key is not UTF-8 PEM")?,
    );
    let keypair =
        rcgen::KeyPair::from_pem(pem.as_str()).context("parse plaintext CA private key")?;
    let der = Zeroizing::new(keypair.serialize_der());
    let (container, s1, s2) = wrap_der(&der)?;
    write_outputs(out, s2_path, &container, &s1, &s2, &der, force)
}

/// Re-wraps an existing container under fresh shards.
fn rewrap_container_to(
    container: &Path,
    s1: Option<&Path>,
    s2: Option<&Path>,
    out: &Path,
    new_s2: &Path,
) -> Result<()> {
    let (default_s1, default_s2) = shard_paths_with(container, Path::new(S2_PATH))?;
    let old_s1_path = s1.unwrap_or(&default_s1);
    let old_s2_path = s2.unwrap_or(&default_s2);

    let container_bytes = read_secure(container, MAX_CONTAINER)?;
    let old = parse_container(&container_bytes)?;
    let old_s1 = read_shard(old_s1_path)?;
    let old_s2 = read_shard(old_s2_path)?;
    let der = unwrap_der(&old, &old_s1, &old_s2)?;

    let (new_container, new_s1, new_s2_bytes) = wrap_der(&der)?;
    if unwrap_der(&new_container, &new_s1, &new_s2_bytes)?.as_slice() != der.as_slice() {
        bail!("new CA key material does not round-trip; refusing to rewrap");
    }

    // Clean the old set before writing the new one. This operation is not
    // atomic: if it fails or the process dies after this point, the primary
    // set is missing or incomplete and must be reset manually.
    remove_primary(container, old_s1_path, old_s2_path)
        .context("remove the old CA key set; reset the CA manually if this failed")?;

    write_outputs(
        out,
        new_s2,
        &new_container,
        &new_s1,
        &new_s2_bytes,
        &der,
        false,
    )
    .context(
        "rewrap failed after removing the old material; regenerate the CA with \
         `cvctl ca --newkey` and redistribute ca.pem",
    )
}

fn remove_primary(container: &Path, s1_path: &Path, s2_path: &Path) -> Result<()> {
    for path in [container, s1_path, s2_path] {
        std::fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

fn write_outputs(
    container_path: &Path,
    s2_path: &Path,
    container: &WrappedCaKey,
    s1: &[u8; SHARD_LEN],
    s2: &[u8; SHARD_LEN],
    expected_der: &[u8],
    force: bool,
) -> Result<()> {
    let (s1_path, _) = shard_paths_with(container_path, s2_path)?;

    // Prove the new material opens before anything is replaced on disk.
    let got = unwrap_der(container, s1, s2)?;
    if got.as_slice() != expected_der {
        bail!("wrapped CA key does not round-trip; refusing to write it");
    }

    let body = serde_json::to_vec_pretty(container)?;
    // Shards first, container last: a crash before the container lands leaves a
    // still-readable old container (or plaintext key) in place.
    write_atomic(&s1_path, s1, force)?;
    write_atomic(s2_path, s2, force)?;
    write_atomic(container_path, &body, force)?;
    Ok(())
}

fn parse_container(bytes: &[u8]) -> Result<WrappedCaKey> {
    let container: WrappedCaKey =
        serde_json::from_slice(bytes).context("parse wrapped CA key container")?;
    container.check()?;
    // Decode the fixed-size fields now so a malformed container fails before
    // any shard is read or any KDF work is done.
    decode_field(&container.salt, SALT_LEN, "salt")?;
    decode_field(&container.nonce, NONCE_LEN, "nonce")?;
    decode_field(&container.tag, TAG_LEN, "tag")?;
    if container.ciphertext.is_empty() {
        bail!("CA key container: ciphertext is empty");
    }
    Ok(container)
}

fn decode_field(value: &str, len: usize, field: &str) -> Result<Vec<u8>> {
    let bytes = STANDARD
        .decode(value)
        .with_context(|| format!("CA key container: {field} is not base64"))?;
    if bytes.len() != len {
        bail!(
            "CA key container: {field} has {} bytes, want {len}",
            bytes.len()
        );
    }
    Ok(bytes)
}

fn derive_kek(s1: &[u8], s2: &[u8], salt: &[u8], iterations: u32) -> Result<Zeroizing<[u8; 32]>> {
    if s1.len() != SHARD_LEN || s2.len() != SHARD_LEN {
        bail!("CA key shards must be {SHARD_LEN} bytes each");
    }
    let iterations = NonZeroU32::new(iterations)
        .context("CA key container: PBKDF2 iterations must be positive")?;
    let mut material = Zeroizing::new([0u8; SHARD_LEN]);
    for (index, byte) in material.iter_mut().enumerate() {
        *byte = s1[index] ^ s2[index] ^ S3_SHARD[index];
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        &*material,
        &mut *kek,
    );
    Ok(kek)
}

fn wrap_der(
    der: &[u8],
) -> Result<(
    WrappedCaKey,
    Zeroizing<[u8; SHARD_LEN]>,
    Zeroizing<[u8; SHARD_LEN]>,
)> {
    if der.is_empty() {
        bail!("CA private key is empty");
    }
    let rng = SystemRandom::new();
    let mut s1 = Zeroizing::new([0u8; SHARD_LEN]);
    let mut s2 = Zeroizing::new([0u8; SHARD_LEN]);
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut *s1)
        .map_err(|_| anyhow::anyhow!("generate CA key shard 1"))?;
    rng.fill(&mut *s2)
        .map_err(|_| anyhow::anyhow!("generate CA key shard 2"))?;
    rng.fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("generate CA key salt"))?;
    rng.fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("generate CA key nonce"))?;

    let kek = derive_kek(&*s1, &*s2, &salt, DEFAULT_ITERATIONS)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &*kek).map_err(|_| anyhow::anyhow!("build CA key AEAD"))?,
    );
    let mut in_out = Zeroizing::new(der.to_vec());
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::try_assume_unique_for_key(&nonce)
                .map_err(|_| anyhow::anyhow!("build CA key nonce"))?,
            Aad::empty(),
            &mut *in_out,
        )
        .map_err(|_| anyhow::anyhow!("encrypt CA private key"))?;

    let container = WrappedCaKey {
        format: FORMAT.to_string(),
        version: VERSION,
        kdf: KDF.to_string(),
        iterations: DEFAULT_ITERATIONS,
        salt: STANDARD.encode(salt),
        cipher: CIPHER.to_string(),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(&*in_out),
        tag: STANDARD.encode(tag.as_ref()),
    };
    Ok((container, s1, s2))
}

fn unwrap_der(
    container: &WrappedCaKey,
    s1: &[u8; SHARD_LEN],
    s2: &[u8; SHARD_LEN],
) -> Result<Zeroizing<Vec<u8>>> {
    container.check()?;
    let salt = decode_field(&container.salt, SALT_LEN, "salt")?;
    let nonce = decode_field(&container.nonce, NONCE_LEN, "nonce")?;
    let tag = decode_field(&container.tag, TAG_LEN, "tag")?;
    let mut ciphertext = STANDARD
        .decode(&container.ciphertext)
        .context("CA key container: ciphertext is not base64")?;
    if ciphertext.is_empty() {
        bail!("CA key container: ciphertext is empty");
    }
    ciphertext.extend_from_slice(&tag);

    let kek = derive_kek(s1, s2, &salt, container.iterations)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &*kek).map_err(|_| anyhow::anyhow!("build CA key AEAD"))?,
    );
    let mut in_out = Zeroizing::new(ciphertext);
    let plaintext = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(&nonce)
                .map_err(|_| anyhow::anyhow!("build CA key nonce"))?,
            Aad::empty(),
            &mut *in_out,
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "CA key container failed authentication; the container and shards may be \
                 from an interrupted rewrap. Reset the CA manually"
            )
        })?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// Reads a file that carries key material: regular, euid-owned, no group or
/// other permission bits, no symlinks, bounded size.
fn read_secure(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let md = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !md.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        bail!(
            "{}: owner uid {} is not the daemon uid {}",
            path.display(),
            md.uid(),
            euid
        );
    }
    if md.mode() & 0o077 != 0 {
        bail!(
            "{}: mode {:o} is group/world accessible; expected 0600",
            path.display(),
            md.mode() & 0o7777
        );
    }
    let mut bytes = Vec::new();
    let mut reader = file.take(max + 1);
    reader
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > max {
        bail!("{} exceeds {max} bytes", path.display());
    }
    Ok(bytes)
}

fn read_shard(path: &Path) -> Result<[u8; SHARD_LEN]> {
    let bytes = read_secure(path, SHARD_LEN as u64)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "{} is {} bytes, want {SHARD_LEN}",
            path.display(),
            bytes.len()
        )
    })
}

fn write_atomic(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    write_atomic_mode(path, bytes, 0o600, force)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; back it up and pass --oldkey or --newkey to replace it",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod {}", parent.display()))?;
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "ca-key".to_string());
    let tmp = parent.join(format!(".{name}.tmp.{}.{stamp}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    let write_result = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("write {}", tmp.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("fsync {}", tmp.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("replace {}", path.display()));
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("cvproxyd-ca-{tag}-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod temp dir");
        dir
    }

    fn write_file(path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn container_for(dir: &Path, s2_path: &Path) -> (PathBuf, PathBuf, PathBuf, Vec<u8>) {
        let der = b"test-pkcs8-der".to_vec();
        let (container, s1, s2) = wrap_der(&der).expect("wrap");
        let s1_path = dir.join(S1_NAME);
        let container_path = dir.join("ca.key");
        write_file(&s1_path, &*s1, 0o600);
        write_file(s2_path, &*s2, 0o600);
        write_file(
            &container_path,
            &serde_json::to_vec_pretty(&container).expect("json"),
            0o600,
        );
        (container_path, s1_path, s2_path.to_path_buf(), der)
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let der = b"pkcs8 bytes".to_vec();
        let (container, s1, s2) = wrap_der(&der).expect("wrap");
        let got = unwrap_der(&container, &s1, &s2).expect("unwrap");
        assert_eq!(got.as_slice(), der.as_slice());
    }

    #[test]
    fn wrong_shard_fails_authentication() {
        let der = b"pkcs8 bytes".to_vec();
        let (container, s1, mut s2) = wrap_der(&der).expect("wrap");
        s2[0] ^= 0xff;
        assert!(unwrap_der(&container, &s1, &s2).is_err());
    }

    #[test]
    fn tampered_container_fails() {
        let der = b"pkcs8 bytes".to_vec();
        let (mut container, s1, s2) = wrap_der(&der).expect("wrap");
        let mut ciphertext = STANDARD.decode(&container.ciphertext).expect("b64");
        ciphertext[0] ^= 0xff;
        container.ciphertext = STANDARD.encode(ciphertext);
        assert!(unwrap_der(&container, &s1, &s2).is_err());
    }

    #[test]
    fn bad_format_is_rejected() {
        let der = b"pkcs8 bytes".to_vec();
        let (mut container, s1, s2) = wrap_der(&der).expect("wrap");
        container.format = "something-else".to_string();
        assert!(unwrap_der(&container, &s1, &s2).is_err());
    }

    #[test]
    fn accepts_container_and_rejects_plaintext_pem() {
        let dir = temp_dir("detect");
        let s2_path = dir.join("2.bin");
        let (container_path, _s1, _s2, der) = container_for(&dir, &s2_path);

        let loaded = load_ca_key_with_s2(&container_path, &s2_path).expect("wrapped");
        assert_eq!(loaded.as_slice(), der.as_slice());

        let pem_path = dir.join("pem.key");
        write_file(
            &pem_path,
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            0o600,
        );
        let error = load_ca_key_with_s2(&pem_path, &s2_path).unwrap_err();
        assert!(error.to_string().contains("cvctl ca generate"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_garbage_and_loose_permissions() {
        let dir = temp_dir("garbage");
        let path = dir.join("ca.key");
        write_file(&path, b"not a key", 0o600);
        assert!(load_ca_key_with_s2(&path, &dir.join("2.bin")).is_err());

        write_file(&path, b"not a key", 0o644);
        assert!(load_ca_key_with_s2(&path, &dir.join("2.bin")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shard_paths_are_absolute_and_derived() {
        let (s1, s2) = shard_paths_with(
            Path::new("/var/lib/credsvault/tls/ca.key"),
            Path::new(S2_PATH),
        )
        .expect("paths");
        assert_eq!(s1, Path::new("/var/lib/credsvault/tls/1.bin"));
        assert_eq!(s2, Path::new(S2_PATH));
        assert!(shard_paths_with(Path::new("ca.key"), Path::new(S2_PATH)).is_err());
    }

    #[test]
    fn wrap_plaintext_key_writes_a_readable_layout() {
        let dir = temp_dir("wrap");
        let key_path = dir.join("ca.key");
        let s2_path = dir.join("2.bin");
        let key = rcgen::KeyPair::generate().expect("generate");
        write_file(&key_path, key.serialize_pem().as_bytes(), 0o600);

        wrap_plaintext_key_to(&key_path, &key_path, &s2_path, true).expect("wrap");
        let bytes = load_ca_key_with_s2(&key_path, &s2_path).expect("load");
        let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(bytes.to_vec()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .expect("parse wrapped key");
        assert_eq!(pair.serialize_der(), *bytes);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rewrap_changes_shards_but_keeps_the_key() {
        let dir = temp_dir("rewrap");
        let key_path = dir.join("ca.key");
        let s2_path = dir.join("2.bin");
        let key = rcgen::KeyPair::generate().expect("generate");
        let original_der = key.serialize_der();
        write_file(&key_path, key.serialize_pem().as_bytes(), 0o600);

        wrap_plaintext_key_to(&key_path, &key_path, &s2_path, true).expect("wrap");
        let before = load_ca_key_with_s2(&key_path, &s2_path)
            .expect("load")
            .to_vec();

        let s1_path = dir.join(S1_NAME);
        rewrap_container_to(
            &key_path,
            Some(&s1_path),
            Some(&s2_path),
            &key_path,
            &s2_path,
        )
        .expect("rewrap");

        let after = load_ca_key_with_s2(&key_path, &s2_path)
            .expect("load")
            .to_vec();
        assert_eq!(before, after);
        assert_eq!(after, original_der);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".bak."))
            .collect();
        assert!(leftovers.is_empty(), "rewrap must not leave backups");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn generate_ca_writes_a_wrapped_set() {
        let dir = temp_dir("generate");
        let out_dir = dir.join("tls");
        let s2_path = dir.join("2.bin");
        generate_ca(&GenerateOptions {
            out_dir: &out_dir,
            s2_path: &s2_path,
            common_name: "AgentCredsVault Test CA",
            days: 30,
            curve: Curve::P256,
            force: false,
            new_key: false,
        })
        .expect("generate");

        let der = load_ca_key_with_s2(&out_dir.join("ca.key"), &s2_path).expect("load");
        assert!(!der.is_empty());
        for (path, mode) in [
            (out_dir.join("ca.key"), 0o600),
            (out_dir.join("1.bin"), 0o600),
            (s2_path.clone(), 0o600),
            (out_dir.join("ca.crt"), 0o644),
            (out_dir.join("ca.pem"), 0o644),
        ] {
            let md = std::fs::metadata(&path).expect("metadata");
            assert_eq!(md.mode() & 0o777, mode, "{}", path.display());
        }
        let cert = std::fs::read_to_string(out_dir.join("ca.crt")).expect("cert");
        assert!(cert.contains("BEGIN CERTIFICATE"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ensure_ca_generates_then_rewraps_in_one_pipeline() {
        let dir = temp_dir("ensure");
        let out_dir = dir.join("tls");
        let s2_path = dir.join("2.bin");
        let mut opts = GenerateOptions {
            out_dir: &out_dir,
            s2_path: &s2_path,
            common_name: "AgentCredsVault Test CA",
            days: 30,
            curve: Curve::P256,
            force: false,
            new_key: false,
        };
        assert_eq!(ensure_ca(&opts).expect("generate"), CaOutcome::Generated);
        let before = load_ca_key_with_s2(&out_dir.join("ca.key"), &s2_path)
            .expect("load")
            .to_vec();

        // Existing CA: the same command re-wraps, but needs --oldkey.
        assert!(ensure_ca(&opts).is_err());
        opts.force = true;
        assert_eq!(ensure_ca(&opts).expect("rewrap"), CaOutcome::Rewrapped);
        let after = load_ca_key_with_s2(&out_dir.join("ca.key"), &s2_path)
            .expect("load")
            .to_vec();
        assert_eq!(before, after);

        // --newkey forces a new CA key pair without requiring --oldkey.
        opts.force = false;
        opts.new_key = true;
        assert_eq!(
            ensure_ca(&opts).expect("regenerate"),
            CaOutcome::Regenerated
        );
        let regenerated = load_ca_key_with_s2(&out_dir.join("ca.key"), &s2_path)
            .expect("load")
            .to_vec();
        assert_ne!(before, regenerated);

        opts.force = true;
        assert!(
            ensure_ca(&opts).is_err(),
            "force and new_key must be mutually exclusive"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
