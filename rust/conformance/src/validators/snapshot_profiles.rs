//! Standalone validator for `spec/v1/entitlement-snapshot-profiles.v1.json` (S03a Y3 fixtures).
//!
//! Zero `erp-sdk` dependency: verifies schemas, frozen SHA-256 hashes, raw Ed25519 signatures over
//! canonical JCS payload bytes, and profile boundary invariants using `paritone-core`.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use paritone_core::{
    canonicalize_jcs_value, decode_verifying_key_b64, jcs_sha256_hex, verify_strict_b64,
};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

/// Validates S03a entitlement-snapshot profiles spec, schemas, and Y3 fixture matrix.
pub(crate) fn validate_entitlement_snapshot_profiles(
    profiles_spec: &Json,
    profiles_schema: &Json,
    closed_schema: &Json,
    closed_schema_raw: &[u8],
    php_extended_schema: &Json,
    fixtures: &Json,
) -> Result<()> {
    let profiles_validator = jsonschema::validator_for(profiles_schema)?;
    ensure!(
        profiles_validator.is_valid(profiles_spec),
        "entitlement-snapshot-profiles.v1.json failed schema validation"
    );
    let closed_validator = jsonschema::options()
        .should_validate_formats(true)
        .build(closed_schema)?;
    let php_ext_validator = jsonschema::options()
        .should_validate_formats(true)
        .build(php_extended_schema)?;

    let closed_sha = hex::encode(Sha256::digest(closed_schema_raw));
    ensure!(
        profiles_spec["compatibility"]["closed_schema_sha256"].as_str()
            == Some(closed_sha.as_str()),
        "closed_schema_sha256 mismatch against spec/v1/entitlement-snapshot.v1.json"
    );
    ensure!(
        profiles_spec["compatibility"]["preserves_closed_v1_bytes"].as_bool() == Some(true)
            && profiles_spec["compatibility"]["allow_silent_key_rename"].as_bool() == Some(false)
            && profiles_spec["compatibility"]["allow_silent_profile_fallback"].as_bool()
                == Some(false)
            && profiles_spec["compatibility"]["compatibility_declared_before_s04"].as_bool()
                == Some(false)
            && profiles_spec["compatibility"]["unknown_format_policy"].as_str()
                == Some("reject_fail_closed"),
        "entitlement-snapshot-profiles.v1.json compatibility guardrails violated"
    );
    ensure!(
        closed_schema["additionalProperties"].as_bool() == Some(false)
            && closed_schema["properties"]["payload"]["additionalProperties"].as_bool()
                == Some(false)
            && closed_schema["properties"]["payload"]["properties"]["quotas"]["additionalProperties"]
                .as_bool()
                == Some(false),
        "closed entitlement-snapshot.v1.json must stay closed (additionalProperties: false)"
    );

    let key_id = fixtures["signing_key_id"]
        .as_str()
        .context("signing_key_id")?;
    let pub_b64 = fixtures["signing_public_key_b64"]
        .as_str()
        .context("signing_public_key_b64")?;
    let vk = decode_verifying_key_b64(pub_b64)
        .map_err(|e| anyhow::anyhow!("invalid fixture signing_public_key_b64: {e}"))?;

    let cases = fixtures["cases"].as_array().context("y3 fixture cases")?;
    let mut seen_ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().context("y3 case id")?;
        ensure!(seen_ids.insert(id.to_owned()), "duplicate y3 case '{id}'");
        let raw_json = case["raw_json"].as_str().context("y3 raw_json")?;
        let raw_sha = case["raw_sha256"].as_str().context("y3 raw_sha256")?;
        let parsed: Json = serde_json::from_str(raw_json)
            .with_context(|| format!("y3 case '{id}' invalid JSON"))?;
        ensure!(
            jcs_sha256_hex(&parsed)? == raw_sha,
            "y3 case '{id}' jcs sha256 mismatch against raw_sha256"
        );
        ensure!(
            hex::encode(Sha256::digest(raw_json.as_bytes())) == raw_sha,
            "y3 case '{id}' raw byte sha256 mismatch against raw_sha256"
        );

        let exp_closed = case["closed_schema_valid"]
            .as_bool()
            .context("closed_schema_valid")?;
        let exp_php_ext = case["php_extended_schema_valid"]
            .as_bool()
            .context("php_extended_schema_valid")?;
        ensure!(
            closed_validator.is_valid(&parsed) == exp_closed,
            "y3 case '{id}': closed_schema_valid mismatch"
        );
        ensure!(
            php_ext_validator.is_valid(&parsed) == exp_php_ext,
            "y3 case '{id}': php_extended_schema_valid mismatch"
        );

        if case["kind"].as_str() == Some("valid") {
            let profile = case["profile"].as_str().context("y3 profile")?;
            let payload = parsed.get("payload").context("y3 valid payload")?;
            let payload_jcs = canonicalize_jcs_value(payload)?;
            match profile {
                "paritone_closed_v1" => {
                    ensure!(
                        parsed["tarifflerKeyId"].as_str() == Some(key_id),
                        "y3 case '{id}': unexpected tarifflerKeyId"
                    );
                    let sig = parsed["signatureEd25519"].as_str().context("sig")?;
                    ensure!(
                        verify_strict_b64(&vk, payload_jcs.as_bytes(), sig),
                        "y3 case '{id}': Ed25519 verification failed"
                    );
                }
                "tariffler_php_extended_v1" => {
                    ensure!(
                        parsed["key_id"].as_str() == Some(key_id),
                        "y3 case '{id}': unexpected key_id"
                    );
                    let declared = parsed["canonical_json"]
                        .as_str()
                        .context("canonical_json")?;
                    ensure!(
                        declared == payload_jcs,
                        "y3 case '{id}': canonical_json != JCS(payload)"
                    );
                    let sig = parsed["signature"].as_str().context("sig")?;
                    ensure!(
                        verify_strict_b64(&vk, declared.as_bytes(), sig),
                        "y3 case '{id}': Ed25519 verification failed"
                    );
                }
                other => anyhow::bail!("unexpected valid y3 profile '{other}'"),
            }
        } else if id == "y3_php_extended_v1_negative_tampered_scope" {
            let declared = parsed["canonical_json"]
                .as_str()
                .context("canonical_json")?;
            let payload_jcs = canonicalize_jcs_value(&parsed["payload"])?;
            ensure!(
                declared != payload_jcs,
                "tampered scope fixture must diverge from canonical_json"
            );
        } else if id == "y3_php_extended_v1_negative_product_code_mismatch" {
            ensure!(
                parsed["payload"]["product_code"] != parsed["payload"]["metadata"]["product_code"],
                "product mismatch fixture must diverge from metadata.product_code"
            );
        }
    }

    for required in [
        "y3_closed_paritone_v1_valid",
        "y3_closed_paritone_v1_with_optional_fields",
        "y3_php_extended_v1_valid",
        "y3_php_extended_v1_non_commercial_legacy",
        "y3_closed_paritone_v1_negative_extra_field",
        "y3_closed_paritone_v1_negative_missing_required",
        "y3_closed_paritone_v1_negative_unknown_schema",
        "y3_php_extended_v1_negative_missing_required",
        "y3_php_extended_v1_negative_tampered_scope",
        "y3_php_extended_v1_negative_product_code_mismatch",
        "y3_mixed_root_negative",
        "y3_unknown_format_negative",
    ] {
        ensure!(
            seen_ids.contains(required),
            "missing required y3 fixture case '{required}'"
        );
    }

    Ok(())
}
