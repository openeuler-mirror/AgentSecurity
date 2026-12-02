//! SDFE JSON container and zero-padding helpers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::backend::BackendError;

pub(super) const MAX_PLAINTEXT: usize = 4 * 1024 * 1024;
pub(super) const BLOCK: usize = 16;
const WRAPPED_MAX: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SdfeFile {
    version: u16,
    plaintext_len: u32,
    wrapped_enc_key: String,
    wrapped_mac_key: String,
    iv: String,
    ciphertext: String,
    mac: String,
}

pub(super) struct Decoded {
    pub(super) version: u16,
    pub(super) plaintext_len: usize,
    pub(super) wrapped_enc_key: Vec<u8>,
    pub(super) wrapped_mac_key: Vec<u8>,
    pub(super) iv: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
    pub(super) mac: Vec<u8>,
}

pub(super) fn encode(
    plaintext_len: usize,
    wrapped_enc_key: &[u8],
    wrapped_mac_key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    mac: &[u8],
) -> Result<Vec<u8>, BackendError> {
    if plaintext_len > MAX_PLAINTEXT {
        return Err(BackendError::TooLarge);
    }
    let file = SdfeFile {
        version: 1,
        plaintext_len: plaintext_len as u32,
        wrapped_enc_key: STANDARD.encode(wrapped_enc_key),
        wrapped_mac_key: STANDARD.encode(wrapped_mac_key),
        iv: STANDARD.encode(iv),
        ciphertext: STANDARD.encode(ciphertext),
        mac: STANDARD.encode(mac),
    };
    serde_json::to_vec(&file).map_err(|_| BackendError::Internal)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Decoded, BackendError> {
    let file: SdfeFile = serde_json::from_slice(bytes).map_err(|_| BackendError::Corrupt)?;
    if file.version != 1 {
        return Err(BackendError::Corrupt);
    }

    let wrapped_enc_key = decode_b64(&file.wrapped_enc_key)?;
    let wrapped_mac_key = decode_b64(&file.wrapped_mac_key)?;
    let iv = decode_b64(&file.iv)?;
    let ciphertext = decode_b64(&file.ciphertext)?;
    let mac = decode_b64(&file.mac)?;

    if wrapped_enc_key.is_empty() || wrapped_enc_key.len() > WRAPPED_MAX {
        return Err(BackendError::Corrupt);
    }
    if wrapped_mac_key.is_empty() || wrapped_mac_key.len() > WRAPPED_MAX {
        return Err(BackendError::Corrupt);
    }
    if iv.len() != BLOCK || mac.len() != 32 {
        return Err(BackendError::Corrupt);
    }
    if ciphertext.is_empty() || ciphertext.len() % BLOCK != 0 {
        return Err(BackendError::Corrupt);
    }
    let plaintext_len = file.plaintext_len as usize;
    if plaintext_len > MAX_PLAINTEXT || ciphertext.len() < plaintext_len {
        return Err(BackendError::Corrupt);
    }

    Ok(Decoded {
        version: file.version,
        plaintext_len,
        wrapped_enc_key,
        wrapped_mac_key,
        iv,
        ciphertext,
        mac,
    })
}

pub(super) fn zero_pad(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![0u8; BLOCK];
    }
    let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, 0);
    out
}

/// Removes zero padding and, if the SDF layer added PKCS#7 on top, that too.
pub(super) fn strip_padding(
    mut data: Vec<u8>,
    plaintext_len: usize,
) -> Result<Vec<u8>, BackendError> {
    if data.len() < plaintext_len {
        return Err(BackendError::Corrupt);
    }

    if data[plaintext_len..].iter().all(|b| *b == 0) {
        data.truncate(plaintext_len);
        return Ok(data);
    }

    if let Some(unpadded) = strip_pkcs7(&data) {
        if unpadded.len() >= plaintext_len && unpadded[plaintext_len..].iter().all(|b| *b == 0) {
            let mut out = unpadded;
            out.truncate(plaintext_len);
            return Ok(out);
        }
    }

    Err(BackendError::Corrupt)
}

fn strip_pkcs7(data: &[u8]) -> Option<Vec<u8>> {
    let last = *data.last()? as usize;
    if !(1..=BLOCK).contains(&last) || data.len() < last {
        return None;
    }
    let split = data.len() - last;
    if data[split..].iter().all(|b| *b as usize == last) {
        Some(data[..split].to_vec())
    } else {
        None
    }
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_b64(value: &str) -> Result<Vec<u8>, BackendError> {
    STANDARD.decode(value).map_err(|_| BackendError::Corrupt)
}
