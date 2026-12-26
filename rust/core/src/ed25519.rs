//! Strict PureEdDSA (Ed25519) verification matching PHP `Paritone\Core\Ed25519`.

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

/// Errors returned when decoding Ed25519 keys or signatures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Ed25519Error {
    /// Key encoding is invalid Base64 or hex.
    #[error("invalid Ed25519 encoding: {0}")]
    InvalidEncoding(String),
    /// Key length is not 32 bytes.
    #[error("Ed25519 verifying key must be exactly 32 bytes")]
    InvalidKeyLength,
    /// Key bytes do not represent a valid non-weak curve point.
    #[error("invalid or weak Ed25519 verifying key: {0}")]
    InvalidKey(String),
}

/// Decodes a Base64-encoded 32-byte Ed25519 verifying key.
pub fn decode_verifying_key_b64(b64: &str) -> Result<VerifyingKey, Ed25519Error> {
    let raw = STANDARD
        .decode(b64.trim())
        .map_err(|e| Ed25519Error::InvalidEncoding(e.to_string()))?;
    decode_verifying_key_bytes(&raw)
}

/// Decodes a hex-encoded 32-byte Ed25519 verifying key.
pub fn decode_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, Ed25519Error> {
    let raw =
        hex::decode(hex_str.trim()).map_err(|e| Ed25519Error::InvalidEncoding(e.to_string()))?;
    decode_verifying_key_bytes(&raw)
}

/// Decodes raw 32-byte Ed25519 verifying key bytes and rejects weak/small-order points.
pub fn decode_verifying_key_bytes(raw: &[u8]) -> Result<VerifyingKey, Ed25519Error> {
    let bytes: [u8; 32] = raw.try_into().map_err(|_| Ed25519Error::InvalidKeyLength)?;
    let vk =
        VerifyingKey::from_bytes(&bytes).map_err(|e| Ed25519Error::InvalidKey(e.to_string()))?;
    if vk.is_weak() {
        return Err(Ed25519Error::InvalidKey(
            "small-order public key rejected".to_owned(),
        ));
    }
    Ok(vk)
}

/// Strictly verifies a detached PureEdDSA Ed25519 signature over `message` with raw key/sig bytes.
///
/// Rejects non-canonical `R`/`S`, weak/small-order public keys, and invalid lengths.
#[must_use]
pub fn verify_strict(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = decode_verifying_key_bytes(key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    vk.verify_strict(message, &sig).is_ok()
}

/// Strictly verifies a Base64-encoded Ed25519 signature with a pre-decoded [`VerifyingKey`].
#[must_use]
pub fn verify_strict_b64(key: &VerifyingKey, message: &[u8], sig_b64: &str) -> bool {
    if key.is_weak() {
        return false;
    }
    let Ok(raw_sig) = STANDARD.decode(sig_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw_sig) else {
        return false;
    };
    key.verify_strict(message, &sig).is_ok()
}
