//! Standalone strict `.axlic` v1.1 entitlement envelope verifier.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use jsonschema::Validator;
use regex::Regex;
use serde_json::Value;
use thiserror::Error;

use crate::ed25519::{decode_verifying_key_b64, verify_strict_b64};
use crate::jcs::{canonicalize_jcs_value, jcs_sha256_hex, scan_json_strict};

/// Verified `.axlic` v1.1 envelope metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAxlic {
    /// Signing key identifier.
    pub key_id: String,
    /// Product code inside `payload.productCode`.
    pub product_code: String,
    /// Monotonic envelope sequence number.
    pub envelope_seq: i64,
    /// Lowercase hex SHA-256 of canonical JCS payload bytes.
    pub payload_sha256: String,
}

/// Errors mapped to canonical Paritone error codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AxlicError {
    /// Raw JSON failed strict lexical admission or JSON syntax parsing.
    #[error("INVALID_JSON")]
    InvalidJson,
    /// Envelope failed `.axlic` v1.1 schema or field validation.
    #[error("INVALID_AXLIC")]
    InvalidAxlic,
    /// Signing key is unknown or Ed25519 strict verification failed.
    #[error("INVALID_SIGNATURE")]
    InvalidSignature,
    /// `payload.productCode` did not match the expected verifying product.
    #[error("PRODUCT_MISMATCH")]
    ProductMismatch,
}

impl AxlicError {
    /// Returns the canonical Paritone error code string.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidJson => "INVALID_JSON",
            Self::InvalidAxlic => "INVALID_AXLIC",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::ProductMismatch => "PRODUCT_MISMATCH",
        }
    }
}

/// Verifies a raw JSON `.axlic` v1.1 envelope against trusted Ed25519 keys and expected product code.
pub fn verify_axlic_v11(
    raw_json: &str,
    trusted_keys: &BTreeMap<String, String>,
    expected_product_code: &str,
    schema_validator: &Validator,
) -> Result<VerifiedAxlic, AxlicError> {
    static PRODUCT_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_-]{1,31}$").ok());

    let product_ok = PRODUCT_RE
        .as_ref()
        .is_some_and(|re| re.is_match(expected_product_code));
    if !product_ok {
        return Err(AxlicError::InvalidAxlic);
    }

    scan_json_strict(raw_json.as_bytes()).map_err(|_| AxlicError::InvalidJson)?;
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| AxlicError::InvalidJson)?;

    if !schema_validator.is_valid(&parsed) {
        return Err(AxlicError::InvalidAxlic);
    }

    if !validate_decimal_limits_i64(&parsed) {
        return Err(AxlicError::InvalidAxlic);
    }

    let key_id = parsed
        .get("keyId")
        .and_then(Value::as_str)
        .ok_or(AxlicError::InvalidAxlic)?;
    let sig_b64 = parsed
        .get("signatureEd25519")
        .and_then(Value::as_str)
        .ok_or(AxlicError::InvalidAxlic)?;
    let payload = parsed.get("payload").ok_or(AxlicError::InvalidAxlic)?;
    let product_code = payload
        .get("productCode")
        .and_then(Value::as_str)
        .ok_or(AxlicError::InvalidAxlic)?;
    let envelope_seq = payload
        .get("envelopeSeq")
        .and_then(Value::as_i64)
        .ok_or(AxlicError::InvalidAxlic)?;

    let payload_jcs = canonicalize_jcs_value(payload).map_err(|_| AxlicError::InvalidAxlic)?;
    let pub_b64 = trusted_keys
        .get(key_id)
        .ok_or(AxlicError::InvalidSignature)?;
    let vk = decode_verifying_key_b64(pub_b64).map_err(|_| AxlicError::InvalidSignature)?;
    if !verify_strict_b64(&vk, payload_jcs.as_bytes(), sig_b64) {
        return Err(AxlicError::InvalidSignature);
    }

    if product_code != expected_product_code {
        return Err(AxlicError::ProductMismatch);
    }

    let payload_sha256 = jcs_sha256_hex(payload).map_err(|_| AxlicError::InvalidAxlic)?;
    Ok(VerifiedAxlic {
        key_id: key_id.to_owned(),
        product_code: product_code.to_owned(),
        envelope_seq,
        payload_sha256,
    })
}

/// Ensures decimal string quota limits fit within signed `i64` (`<= 9223372036854775807`),
/// matching PHP `Axlic::isDecimalLimit` and Rust `erp-sdk`.
fn validate_decimal_limits_i64(envelope: &Value) -> bool {
    let Some(quotas) = envelope
        .get("payload")
        .and_then(|p| p.get("planeCTariffler"))
        .and_then(|c| c.get("quotas"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    for field in ["maxStorageBytes", "monthlyAiCreditsMinor"] {
        let Some(raw) = quotas.get(field).and_then(Value::as_str) else {
            return false;
        };
        if raw.parse::<i64>().is_err() {
            return false;
        }
    }
    for ext_field in ["extraQuotas", "productLimits"] {
        if let Some(ext) = quotas.get(ext_field).and_then(Value::as_object) {
            for val in ext.values() {
                if let Some(raw) = val.as_str()
                    && raw.parse::<i64>().is_err()
                {
                    return false;
                }
            }
        }
    }
    true
}
