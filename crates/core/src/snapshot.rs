//! Cross-language signed entitlement snapshot envelopes (closed Paritone v1 & PHP extended v1).

use crate::crypto::{decode_ed25519_verifying_key_b64, verify_ed25519_strict};
use crate::error::ErrorCode;
use crate::jcs::canonicalize_jcs_value;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Explicit wire profile for entitlement snapshots (`spec/v1/entitlement-snapshot-profiles.v1.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnapshotProfile {
    /// Strict closed camelCase Paritone v1 envelope.
    #[serde(rename = "paritone.entitlement.v1")]
    ClosedParitoneV1,
    /// PHP `SignedSnapshot::toArray` extended envelope (`key_id`, `canonical_json`, `signature`).
    #[serde(rename = "tariffler_php_extended_v1")]
    TarifflerPhpExtendedV1,
}

/// Normalized entitlement snapshot payload decoded without silent key renaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPayloadV1 {
    /// Tenant identifier (`ten_...`).
    pub account_id: String,
    /// Assignment revision identifier.
    pub assignment_revision_id: String,
    /// Monotonic Tariffler policy epoch.
    pub policy_epoch: i64,
    /// Optional product scope key.
    pub scope_key: Option<String>,
    /// Optional product code.
    pub product_code: Option<String>,
    /// Optional edition code.
    pub edition: Option<String>,
    /// Active entitlement slot keys.
    pub active_slots: BTreeSet<String>,
}

/// Verified or parsed signed snapshot preserving its original profile and raw canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarifflerSignedSnapshotV1 {
    /// Wire profile detected strictly without mixing root keys.
    pub profile: SnapshotProfile,
    /// Signing key identifier.
    pub key_id: String,
    /// Raw canonical signed bytes verified verbatim (no key rename before Ed25519 check).
    pub raw_signed_bytes: Vec<u8>,
    /// Base64 signature bytes.
    pub signature_b64: String,
    /// Normalized payload view.
    pub payload: SnapshotPayloadV1,
}

/// Parse a raw entitlement snapshot JSON in either closed Paritone v1 or PHP extended v1,
/// rejecting mixed-root envelopes and verifying the Ed25519 signature over the exact original bytes.
pub fn parse_signed_snapshot(
    raw_json: &str,
    trusted_keys_b64: &BTreeMap<String, String>,
) -> Result<TarifflerSignedSnapshotV1, ErrorCode> {
    let root: Value = serde_json::from_str(raw_json).map_err(|_| ErrorCode::InvalidJson)?;
    let obj = root.as_object().ok_or(ErrorCode::InvalidProfile)?;

    let is_closed = obj.contains_key("tarifflerKeyId") || obj.contains_key("signatureEd25519");
    let is_php_ext =
        obj.contains_key("key_id") || obj.contains_key("canonical_json") || obj.contains_key("signature");
    if is_closed == is_php_ext {
        return Err(ErrorCode::InvalidProfile);
    }

    let snap = if is_closed {
        parse_closed(obj)?
    } else {
        parse_php_extended(obj)?
    };

    let pub_b64 = trusted_keys_b64
        .get(&snap.key_id)
        .ok_or(ErrorCode::InvalidSignature)?;
    let vk = decode_ed25519_verifying_key_b64(pub_b64)?;
    let sig = STANDARD
        .decode(&snap.signature_b64)
        .map_err(|_| ErrorCode::InvalidSignature)?;
    verify_ed25519_strict(vk.as_bytes(), &snap.raw_signed_bytes, &sig)?;

    Ok(snap)
}

fn parse_closed(obj: &serde_json::Map<String, Value>) -> Result<TarifflerSignedSnapshotV1, ErrorCode> {
    if obj.len() != 3
        || !obj.contains_key("tarifflerKeyId")
        || !obj.contains_key("payload")
        || !obj.contains_key("signatureEd25519")
    {
        return Err(ErrorCode::InvalidProfile);
    }
    let key_id = req_str(obj, "tarifflerKeyId")?;
    let sig_b64 = req_str(obj, "signatureEd25519")?;
    let payload_val = obj.get("payload").ok_or(ErrorCode::InvalidProfile)?;
    let p = payload_val.as_object().ok_or(ErrorCode::InvalidProfile)?;
    if req_str(p, "schema")? != "entitlement.snapshot.v1" {
        return Err(ErrorCode::InvalidProfile);
    }
    let raw_bytes = canonicalize_jcs_value(payload_val)?.into_bytes();

    Ok(TarifflerSignedSnapshotV1 {
        profile: SnapshotProfile::ClosedParitoneV1,
        key_id,
        raw_signed_bytes: raw_bytes,
        signature_b64: sig_b64,
        payload: SnapshotPayloadV1 {
            account_id: req_str(p, "accountId")?,
            assignment_revision_id: req_str(p, "assignmentRevisionId")?,
            policy_epoch: p
                .get("policyEpoch")
                .and_then(Value::as_i64)
                .ok_or(ErrorCode::InvalidProfile)?,
            scope_key: opt_str(p, "scopeKey"),
            product_code: opt_str(p, "productCode"),
            edition: opt_str(p, "edition"),
            active_slots: req_slots(p, "activeSlots")?,
        },
    })
}

fn parse_php_extended(
    obj: &serde_json::Map<String, Value>,
) -> Result<TarifflerSignedSnapshotV1, ErrorCode> {
    let key_id = req_str(obj, "key_id")?;
    let sig_b64 = req_str(obj, "signature")?;
    let canonical_json = req_str(obj, "canonical_json")?;
    let decoded: Value =
        serde_json::from_str(&canonical_json).map_err(|_| ErrorCode::InvalidJson)?;
    let p = decoded.as_object().ok_or(ErrorCode::InvalidProfile)?;

    if req_str(p, "schema")? != "entitlement.snapshot.v1" {
        return Err(ErrorCode::InvalidProfile);
    }

    // If outer `payload` is present, it must match canonical_json byte-for-byte after JCS.
    if let Some(outer_payload) = obj.get("payload")
        && canonicalize_jcs_value(outer_payload)? != canonical_json
    {
        return Err(ErrorCode::InvalidSignature);
    }

    let account_id = p
        .get("subject")
        .and_then(Value::as_object)
        .and_then(|s| s.get("external_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| req_str(p, "tenant_id").ok())
        .or_else(|| req_str(p, "account_id").ok())
        .ok_or(ErrorCode::InvalidProfile)?;
    let assignment_revision_id = req_str(p, "assignment_revision_id")?;
    let policy_epoch = p
        .get("policy_epoch")
        .and_then(Value::as_i64)
        .ok_or(ErrorCode::InvalidProfile)?;
    let _funding_mode = req_str(p, "funding_mode")?;
    let scope_key = opt_str(p, "scope_key");
    let product_code = opt_str(p, "product_code");
    let edition = opt_str(p, "edition");
    let active_slots = req_slots(p, "active_slots")?;

    // Check outer metadata consistency against signed metadata if present.
    if let Some(meta) = p.get("metadata").and_then(Value::as_object) {
        if let Some(meta_prod) = meta.get("product_code").and_then(Value::as_str)
            && product_code.as_deref() != Some(meta_prod)
        {
            return Err(ErrorCode::ProductMismatch);
        }
        if let Some(meta_scope) = meta.get("scope_key").and_then(Value::as_str)
            && scope_key.as_deref() != Some(meta_scope)
        {
            return Err(ErrorCode::InvalidSignature);
        }
    }

    Ok(TarifflerSignedSnapshotV1 {
        profile: SnapshotProfile::TarifflerPhpExtendedV1,
        key_id,
        raw_signed_bytes: canonical_json.into_bytes(),
        signature_b64: sig_b64,
        payload: SnapshotPayloadV1 {
            account_id,
            assignment_revision_id,
            policy_epoch,
            scope_key,
            product_code,
            edition,
            active_slots,
        },
    })
}

fn req_str(map: &serde_json::Map<String, Value>, key: &str) -> Result<String, ErrorCode> {
    map.get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or(ErrorCode::InvalidProfile)
}

fn opt_str(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

fn req_slots(
    map: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<BTreeSet<String>, ErrorCode> {
    let arr = map
        .get(key)
        .and_then(Value::as_array)
        .ok_or(ErrorCode::InvalidProfile)?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item.as_str().ok_or(ErrorCode::InvalidProfile)?;
        set.insert(s.to_owned());
    }
    Ok(set)
}
