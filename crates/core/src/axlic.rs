//! `.axlic` v1.1 envelope verification and monotonic envelope sequence evaluation.

use crate::crypto::{decode_ed25519_verifying_key_b64, verify_ed25519_strict};
use crate::error::ErrorCode;
use crate::event::{is_lower_hex, is_utc_timestamp};
use crate::jcs::{canonicalize_jcs_value, scan_json_strict};
use crate::ulid::PrefixedUlid;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MAX_DECIMAL_I64: &str = "9223372036854775807";

const CONTOURS: &[&str] = &[
    "standalone_solo",
    "smb_team",
    "corp_holding",
    "partner_b2b2c",
    "onprem_enterprise",
    "venue_fleet",
    "kiosk_pos",
];
const LEASE_MODES: &[&str] = &[
    "perpetual",
    "annual_subscription",
    "monthly_cloud_slice",
    "partner_wholesale_pool",
];
const FUNDING_MODES: &[&str] = &["direct", "self_pay", "hybrid_partner_sponsored"];
const HW_REQUIRED_CONTOURS: &[&str] = &["standalone_solo", "onprem_enterprise"];
const HW_TRAITS: &[&str] = &[
    "os_machine_id",
    "smbios_uuid",
    "cpu_topology",
    "boot_volume_uuid",
    "primary_nic_pcie",
];

/// Verification failure mapped to a canonical Paritone `ErrorCode`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {detail}")]
pub struct AxlicError {
    /// Canonical Paritone error code.
    pub code: ErrorCode,
    /// Diagnostic detail.
    pub detail: String,
}

impl AxlicError {
    fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// Verified metadata extracted from a valid `.axlic` v1.1 envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAxlic {
    /// Signing key identifier.
    pub key_id: String,
    /// Verified product code.
    pub product_code: String,
    /// Monotonic envelope sequence number.
    pub envelope_seq: i64,
    /// SHA-256 hex digest of the canonical JCS payload bytes.
    pub payload_sha256: String,
    /// Parsed payload JSON object.
    pub payload: Value,
}

/// Result of evaluating an incoming envelope sequence against stored state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeSeqOutcome {
    /// Sequence strictly advanced; persist new state and emit event.
    AcceptedAdvance,
    /// Same sequence and identical payload digest; idempotent no-op.
    IdempotentNoop,
    /// Same sequence with differing payload digest; quarantine conflict.
    ConflictQuarantine,
    /// Sequence older than stored state; reject stale replay.
    StaleRejected {
        /// Stored sequence number.
        stored_seq: i64,
        /// Incoming sequence number.
        incoming_seq: i64,
    },
}

/// Evaluate monotonic envelope sequence progression (`fixtures/v1/behavior/EnvelopeSequence.json`).
#[must_use]
pub fn evaluate_envelope_seq(
    stored_seq: i64,
    stored_sha256: Option<&str>,
    incoming_seq: i64,
    incoming_sha256: &str,
) -> EnvelopeSeqOutcome {
    if incoming_seq > stored_seq {
        EnvelopeSeqOutcome::AcceptedAdvance
    } else if incoming_seq < stored_seq {
        EnvelopeSeqOutcome::StaleRejected {
            stored_seq,
            incoming_seq,
        }
    } else if stored_sha256 == Some(incoming_sha256) {
        EnvelopeSeqOutcome::IdempotentNoop
    } else {
        EnvelopeSeqOutcome::ConflictQuarantine
    }
}

/// Strictly parse, validate structure, verify Ed25519 signature over canonical JCS payload,
/// and enforce exact `productCode` match for an `.axlic` v1.1 envelope.
pub fn verify_axlic_v11(
    raw_json: &str,
    trusted_keys_b64: &BTreeMap<String, String>,
    expected_product_code: &str,
) -> Result<VerifiedAxlic, AxlicError> {
    if !is_product_code(expected_product_code) {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid expectedProductCode",
        ));
    }
    if scan_json_strict(raw_json.as_bytes()).is_err() {
        return Err(AxlicError::new(
            ErrorCode::InvalidJson,
            "non-strict or malformed JSON",
        ));
    }
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|_| AxlicError::new(ErrorCode::InvalidJson, "JSON parse error"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "root must be object"))?;

    require_exact_keys(
        obj,
        &["envelopeVersion", "keyId", "payload", "signatureEd25519"],
    )?;

    if obj.get("envelopeVersion").and_then(Value::as_i64) != Some(1) {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "envelopeVersion must be 1",
        ));
    }
    let key_id = obj
        .get("keyId")
        .and_then(Value::as_str)
        .filter(|s| is_key_id(s))
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid keyId"))?;
    let sig_b64 = obj
        .get("signatureEd25519")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 88 && s.ends_with("==") && is_b64_body(&s[..86]))
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid signatureEd25519"))?;
    let payload_val = obj
        .get("payload")
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "missing payload"))?;
    let payload = payload_val
        .as_object()
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "payload must be object"))?;

    validate_payload(payload)?;

    let payload_jcs = canonicalize_jcs_value(payload_val)
        .map_err(|_| AxlicError::new(ErrorCode::InvalidJson, "JCS canonicalization failed"))?;

    let raw_key_b64 = trusted_keys_b64
        .get(key_id)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidSignature, "untrusted keyId"))?;
    let vk = decode_ed25519_verifying_key_b64(raw_key_b64)
        .map_err(|_| AxlicError::new(ErrorCode::InvalidSignature, "invalid trusted key"))?;
    let sig_bytes = STANDARD
        .decode(sig_b64)
        .map_err(|_| AxlicError::new(ErrorCode::InvalidSignature, "invalid signature base64"))?;
    verify_ed25519_strict(vk.as_bytes(), payload_jcs.as_bytes(), &sig_bytes)
        .map_err(|_| AxlicError::new(ErrorCode::InvalidSignature, "signature mismatch"))?;

    let product_code = payload
        .get("productCode")
        .and_then(Value::as_str)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "missing productCode"))?;
    if product_code != expected_product_code {
        return Err(AxlicError::new(
            ErrorCode::ProductMismatch,
            format!("expected {expected_product_code}, got {product_code}"),
        ));
    }

    let envelope_seq = payload
        .get("envelopeSeq")
        .and_then(Value::as_i64)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "missing envelopeSeq"))?;

    Ok(VerifiedAxlic {
        key_id: key_id.to_owned(),
        product_code: product_code.to_owned(),
        envelope_seq,
        payload_sha256: hex::encode(Sha256::digest(payload_jcs.as_bytes())),
        payload: payload_val.clone(),
    })
}

fn validate_payload(p: &Map<String, Value>) -> Result<(), AxlicError> {
    require_allowed_keys(
        p,
        &[
            "schema",
            "productCode",
            "envelopeId",
            "envelopeSeq",
            "accountId",
            "issuedAt",
            "planeAInstance",
            "planeBRegcontent",
            "planeCTariffler",
        ],
        &["edition"],
    )?;

    if p.get("schema").and_then(Value::as_str) != Some("axioma.entitlement.envelope.v1.1") {
        return Err(AxlicError::new(ErrorCode::InvalidAxlic, "invalid schema"));
    }
    if !p
        .get("productCode")
        .and_then(Value::as_str)
        .is_some_and(is_product_code)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid productCode",
        ));
    }
    if let Some(ed) = p.get("edition")
        && !ed.is_null()
        && !ed.as_str().is_some_and(|s| is_slug(s, 1, 64))
    {
        return Err(AxlicError::new(ErrorCode::InvalidAxlic, "invalid edition"));
    }
    if !p
        .get("envelopeId")
        .and_then(Value::as_str)
        .is_some_and(|s| PrefixedUlid::parse(s).is_ok())
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid envelopeId",
        ));
    }
    if !p
        .get("envelopeSeq")
        .and_then(Value::as_i64)
        .is_some_and(|v| (1..=MAX_SAFE_INT).contains(&v))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid envelopeSeq",
        ));
    }
    if !p
        .get("accountId")
        .and_then(Value::as_str)
        .is_some_and(|s| PrefixedUlid::parse(s).is_ok_and(|u| u.prefix() == "ten_"))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid accountId",
        ));
    }
    if !p
        .get("issuedAt")
        .and_then(Value::as_str)
        .is_some_and(is_utc_timestamp)
    {
        return Err(AxlicError::new(ErrorCode::InvalidAxlic, "invalid issuedAt"));
    }

    let a = p
        .get("planeAInstance")
        .and_then(Value::as_object)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid planeAInstance"))?;
    let b = p
        .get("planeBRegcontent")
        .and_then(Value::as_object)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid planeBRegcontent"))?;
    let c = p
        .get("planeCTariffler")
        .and_then(Value::as_object)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid planeCTariffler"))?;

    validate_plane_a(a)?;
    validate_plane_b(b)?;
    validate_plane_c(c)?;
    Ok(())
}

fn validate_plane_a(a: &Map<String, Value>) -> Result<(), AxlicError> {
    require_allowed_keys(
        a,
        &[
            "contour",
            "instanceId",
            "leaseMode",
            "expiresAt",
            "graceDays",
            "warnBeforeDays",
            "monotonicClockAnchorEpochSec",
            "hwBinding",
        ],
        &[
            "paidThroughPeriod",
            "onlineLeaseUntil",
            "activationHoldUntil",
            "rebindLineageParent",
            "hubIdentityPubKey",
        ],
    )?;

    let contour = a
        .get("contour")
        .and_then(Value::as_str)
        .filter(|s| CONTOURS.contains(s))
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid contour"))?;
    let inst_ok = |s: &str| PrefixedUlid::parse(s).is_ok_and(|u| u.prefix() == "inst_");
    if !a.get("instanceId").and_then(Value::as_str).is_some_and(inst_ok) {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid instanceId",
        ));
    }
    if let Some(parent) = a.get("rebindLineageParent")
        && !parent.is_null()
        && !parent.as_str().is_some_and(inst_ok)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid rebindLineageParent",
        ));
    }
    if let Some(hub_key) = a.get("hubIdentityPubKey")
        && !hub_key.is_null()
    {
        let valid = hub_key
            .as_str()
            .is_some_and(|s| s.len() == 44 && s.ends_with('=') && STANDARD.decode(s).is_ok_and(|d| d.len() == 32));
        if !valid {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                "invalid hubIdentityPubKey",
            ));
        }
    }
    if !a
        .get("leaseMode")
        .and_then(Value::as_str)
        .is_some_and(|s| LEASE_MODES.contains(&s))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid leaseMode",
        ));
    }
    if let Some(ptp) = a.get("paidThroughPeriod")
        && !ptp.is_null()
        && !ptp.as_str().is_some_and(is_year_month)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid paidThroughPeriod",
        ));
    }
    if !a
        .get("graceDays")
        .and_then(Value::as_i64)
        .is_some_and(|v| (14..=30).contains(&v))
        || !a
            .get("warnBeforeDays")
            .and_then(Value::as_i64)
            .is_some_and(|v| (7..=30).contains(&v))
        || !a
            .get("monotonicClockAnchorEpochSec")
            .and_then(Value::as_i64)
            .is_some_and(|v| (0..=MAX_SAFE_INT).contains(&v))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid planeA bounds",
        ));
    }
    for key in ["expiresAt", "onlineLeaseUntil", "activationHoldUntil"] {
        if let Some(v) = a.get(key)
            && !v.is_null()
            && !v.as_str().is_some_and(is_utc_timestamp)
        {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                format!("invalid {key}"),
            ));
        }
    }
    let hw = a.get("hwBinding");
    if let Some(hw_val) = hw
        && (!hw_val.is_null() || HW_REQUIRED_CONTOURS.contains(&contour))
    {
        let hw_obj = hw_val
            .as_object()
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "hwBinding required"))?;
        validate_hw_binding(hw_obj)?;
    }
    Ok(())
}

fn validate_hw_binding(hw: &Map<String, Value>) -> Result<(), AxlicError> {
    require_exact_keys(hw, &["installSaltHex", "thresholdK", "totalN", "traitDigests"])?;
    if !hw
        .get("installSaltHex")
        .and_then(Value::as_str)
        .is_some_and(|s| is_lower_hex(s, 32))
        || hw.get("thresholdK").and_then(Value::as_i64) != Some(3)
        || hw.get("totalN").and_then(Value::as_i64) != Some(5)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid hwBinding header",
        ));
    }
    let digests = hw
        .get("traitDigests")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 5)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid traitDigests"))?;
    let mut seen = BTreeSet::new();
    for item in digests {
        let s = item
            .as_str()
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "traitDigest not string"))?;
        let (trait_name, rest) = s
            .split_once(":sha256:")
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid traitDigest"))?;
        if !HW_TRAITS.contains(&trait_name) || !is_lower_hex(rest, 64) || !seen.insert(trait_name) {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                "invalid or duplicate traitDigest",
            ));
        }
    }
    Ok(())
}

fn validate_plane_b(b: &Map<String, Value>) -> Result<(), AxlicError> {
    let channel_key = if b.contains_key("deliveryChannel") {
        "deliveryChannel"
    } else {
        "tksSubmissionProvider"
    };
    require_exact_keys(
        b,
        &[
            "channels",
            "updatesUntil",
            "lawWatchDeltasEnabled",
            channel_key,
            "tksSubmissionOrgsQuota",
            "stalePackReadWriteAllowed",
        ],
    )?;
    let channels = b
        .get("channels")
        .and_then(Value::as_array)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid channels"))?;
    let mut seen = BTreeSet::new();
    for ch in channels {
        let s = ch
            .as_str()
            .filter(|s| {
                (2..=64).contains(&s.len())
                    && s.as_bytes()[0].is_ascii_lowercase().then_some(()).or_else(|| s.as_bytes()[0].is_ascii_digit().then_some(())).is_some()
                    && s.bytes()
                        .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || matches!(x, b'_' | b'+' | b'-'))
            })
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid channel"))?;
        if !seen.insert(s) {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                "duplicate channel",
            ));
        }
    }
    if !b
        .get("updatesUntil")
        .and_then(Value::as_str)
        .is_some_and(is_utc_timestamp)
        || !b.get("lawWatchDeltasEnabled").is_some_and(Value::is_boolean)
        || !b
            .get(channel_key)
            .and_then(Value::as_str)
            .is_some_and(|s| is_slug(s, 2, 64))
        || !b
            .get("tksSubmissionOrgsQuota")
            .and_then(Value::as_i64)
            .is_some_and(|v| (0..=100_000).contains(&v))
        || !b
            .get("stalePackReadWriteAllowed")
            .is_some_and(Value::is_boolean)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid planeB field",
        ));
    }
    Ok(())
}

fn validate_plane_c(c: &Map<String, Value>) -> Result<(), AxlicError> {
    require_allowed_keys(
        c,
        &[
            "assignmentRevisionId",
            "tarifflerPolicyEpoch",
            "fundingMode",
            "activeSlots",
            "airgapLocalAiEd25519Pub",
            "quotas",
        ],
        &["slotPaidThrough", "scopeKey", "scopeAttrs"],
    )?;
    let rev_ok = |s: &str| {
        s.strip_prefix("trf_rev_")
            .map(|rest| PrefixedUlid::parse(&format!("rev_{rest}")).is_ok())
            .unwrap_or_else(|| PrefixedUlid::parse(s).is_ok())
    };
    if !c
        .get("assignmentRevisionId")
        .and_then(Value::as_str)
        .is_some_and(rev_ok)
        || !c
            .get("tarifflerPolicyEpoch")
            .and_then(Value::as_i64)
            .is_some_and(|v| (0..=MAX_SAFE_INT).contains(&v))
        || !c
            .get("fundingMode")
            .and_then(Value::as_str)
            .is_some_and(|s| FUNDING_MODES.contains(&s))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid planeC header",
        ));
    }
    if let Some(sk) = c.get("scopeKey")
        && !sk.is_null()
        && !sk.as_str().is_some_and(|s| {
            (1..=128).contains(&s.len())
                && (s.as_bytes()[0].is_ascii_lowercase() || s.as_bytes()[0].is_ascii_digit())
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
                })
        })
    {
        return Err(AxlicError::new(ErrorCode::InvalidAxlic, "invalid scopeKey"));
    }
    let slots = c
        .get("activeSlots")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid activeSlots"))?;
    let mut seen_slots = BTreeSet::new();
    for slot in slots {
        let s = slot
            .as_str()
            .filter(|s| is_slot_key(s))
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid slot key"))?;
        if !seen_slots.insert(s) {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                "duplicate slot key",
            ));
        }
    }
    if let Some(ai_pub) = c.get("airgapLocalAiEd25519Pub")
        && !ai_pub.is_null()
        && !ai_pub
            .as_str()
            .is_some_and(|s| s.len() == 44 && s.ends_with('='))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid airgapLocalAiEd25519Pub",
        ));
    }
    if let Some(spt) = c.get("slotPaidThrough")
        && !spt.is_null()
    {
        let map = spt
            .as_object()
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid slotPaidThrough"))?;
        for (k, v) in map {
            if !is_slot_key(k) || !v.as_str().is_some_and(is_year_month) {
                return Err(AxlicError::new(
                    ErrorCode::InvalidAxlic,
                    "invalid slotPaidThrough entry",
                ));
            }
        }
    }
    if let Some(attrs) = c.get("scopeAttrs")
        && !attrs.is_null()
    {
        let map = attrs
            .as_object()
            .filter(|m| m.len() <= 32)
            .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid scopeAttrs"))?;
        for v in map.values() {
            if !v.as_str().is_some_and(|s| s.chars().count() <= 256) {
                return Err(AxlicError::new(
                    ErrorCode::InvalidAxlic,
                    "invalid scopeAttrs value",
                ));
            }
        }
    }
    let quotas = c
        .get("quotas")
        .and_then(Value::as_object)
        .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "invalid quotas"))?;
    validate_quotas(quotas)
}

fn validate_quotas(q: &Map<String, Value>) -> Result<(), AxlicError> {
    require_allowed_keys(
        q,
        &["maxStorageBytes", "monthlyAiCreditsMinor"],
        &[
            "maxActiveOrgs",
            "maxConcurrentSeats",
            "maxActiveVenues",
            "extraQuotas",
            "productLimits",
        ],
    )?;
    if !q
        .get("maxStorageBytes")
        .and_then(Value::as_str)
        .is_some_and(is_decimal_limit)
        || !q
            .get("monthlyAiCreditsMinor")
            .and_then(Value::as_str)
            .is_some_and(is_decimal_limit)
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "invalid decimal quota limit",
        ));
    }
    for field in ["maxActiveOrgs", "maxConcurrentSeats", "maxActiveVenues"] {
        if let Some(v) = q.get(field)
            && !v.is_null()
            && !v.as_i64().is_some_and(|n| (0..=100_000).contains(&n))
        {
            return Err(AxlicError::new(
                ErrorCode::InvalidAxlic,
                format!("invalid {field}"),
            ));
        }
    }
    let has_extra = q.contains_key("extraQuotas");
    let has_product = q.contains_key("productLimits");
    if has_extra && has_product {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "extraQuotas and productLimits are mutually exclusive",
        ));
    }
    for field in ["extraQuotas", "productLimits"] {
        if let Some(val) = q.get(field) {
            let map = val
                .as_object()
                .ok_or_else(|| AxlicError::new(ErrorCode::InvalidAxlic, "extension must be object"))?;
            for (name, lim) in map {
                if !is_camel_name(name)
                    || (!lim.is_null()
                        && !lim
                            .as_i64()
                            .is_some_and(|n| (0..=MAX_SAFE_INT).contains(&n))
                        && !lim.as_str().is_some_and(is_decimal_limit))
                {
                    return Err(AxlicError::new(
                        ErrorCode::InvalidAxlic,
                        "invalid quota extension entry",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn require_exact_keys(map: &Map<String, Value>, required: &[&str]) -> Result<(), AxlicError> {
    if map.len() != required.len() || required.iter().any(|k| !map.contains_key(*k)) {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "unexpected or missing keys",
        ));
    }
    Ok(())
}

fn require_allowed_keys(
    map: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), AxlicError> {
    if required.iter().any(|k| !map.contains_key(*k))
        || map
            .keys()
            .any(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err(AxlicError::new(
            ErrorCode::InvalidAxlic,
            "unexpected or missing keys",
        ));
    }
    Ok(())
}

fn is_product_code(s: &str) -> bool {
    (2..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_key_id(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && (s.as_bytes()[0].is_ascii_lowercase() || s.as_bytes()[0].is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_slug(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && (s.as_bytes()[0].is_ascii_lowercase() || s.as_bytes()[0].is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_b64_body(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

fn is_year_month(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7
        && b[4] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(&b[5..7])
            .ok()
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| (1..=12).contains(&m))
}

fn is_slot_key(s: &str) -> bool {
    let Some((prefix, rest)) = s.split_once(':') else {
        return false;
    };
    !prefix.is_empty()
        && prefix.as_bytes()[0].is_ascii_lowercase()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'-'))
}

fn is_decimal_limit(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    !s.is_empty()
        && s.len() <= 19
        && s.as_bytes()[0] != b'0'
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() < 19 || s <= MAX_DECIMAL_I64)
}

fn is_camel_name(s: &str) -> bool {
    (2..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
