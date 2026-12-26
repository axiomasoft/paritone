//! Validator for `spec/v1/resource-binding.v1.json` (C02 independent version epochs contract).

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde_json::{Value as Json, json};

/// Evaluates one resource-binding fixture case fail-closed.
pub(crate) fn evaluate_resource_binding(spec: &Json, case: &Json) -> Result<Json> {
    let reactions = &spec["change_reactions"];
    let as_reaction = |key: &str| -> Result<Json> {
        reactions
            .get(key)
            .cloned()
            .with_context(|| format!("missing change reaction '{key}'"))
    };

    let format = case["format"].as_str().context("case format")?;
    let current_spec = spec["spec"].as_str().context("spec marker")?;
    let legacy_formats = spec["legacy_format_rules"]["supported_legacy_formats"]
        .as_array()
        .context("supported_legacy_formats")?;
    let is_legacy = legacy_formats.iter().any(|f| f.as_str() == Some(format));
    if format != current_spec && !is_legacy {
        return as_reaction("unknown_version");
    }

    let req_v = case["request_versions"]
        .as_object()
        .context("request_versions")?;
    let cur_v = case["current_versions"]
        .as_object()
        .context("current_versions")?;

    let missing_reaction = if is_legacy {
        "legacy_incomplete"
    } else {
        "unknown_version"
    };

    for field in [
        "binding_version",
        "placement_epoch",
        "policy_epoch",
        "staff_epoch",
    ] {
        if !req_v.get(field).is_some_and(Json::is_u64)
            || !cur_v.get(field).is_some_and(Json::is_u64)
        {
            return as_reaction(missing_reaction);
        }
    }

    match (
        case.get("request_resource_scope"),
        case.get("current_resource_scope"),
    ) {
        (None, None) => {}
        (Some(r), Some(c)) if r.is_string() && c.is_string() => {
            if r != c {
                return as_reaction("placement_changed");
            }
        }
        _ => return as_reaction(missing_reaction),
    }

    for (field, reaction_key) in [
        ("placement_epoch", "placement_changed"),
        ("recovery_generation", "recovery_generation_changed"),
        ("policy_epoch", "policy_changed"),
        ("staff_epoch", "staff_changed"),
        ("venue_authority_epoch", "venue_authority_changed"),
        ("binding_version", "route_changed"),
    ] {
        match (req_v.get(field), cur_v.get(field)) {
            (None, None) => {}
            (Some(req_val), Some(current_val)) if req_val.is_u64() && current_val.is_u64() => {
                if req_val != current_val {
                    return as_reaction(reaction_key);
                }
            }
            _ => return as_reaction(missing_reaction),
        }
    }

    if case["is_retry_after_refusal"].as_bool() == Some(true)
        && case["outcome_reconciled"].as_bool() != Some(true)
    {
        return Ok(json!({
            "decision": "deny",
            "error_code": spec["retry_rules"]["missing_reconciliation_error_code"],
            "http_status": spec["retry_rules"]["missing_reconciliation_http_status"],
            "action": "reconcile_outcome_first",
            "write_allowed": false,
            "retry_requires_outcome_reconciliation": true,
        }));
    }

    Ok(json!({
        "decision": "allow",
        "error_code": Json::Null,
        "http_status": 200,
        "action": "proceed",
        "write_allowed": true,
        "retry_requires_outcome_reconciliation": false,
    }))
}

/// Validates `resource-binding.v1.json` against its schema, GUC/sibling contracts, and I2 fixtures.
pub(crate) fn validate_resource_binding(
    spec: &Json,
    schema: &Json,
    guc: &Json,
    sibling: &Json,
    fixtures: &Json,
) -> Result<()> {
    let validator = jsonschema::validator_for(schema)?;
    ensure!(
        validator.is_valid(spec),
        "resource-binding.v1.json failed schema validation"
    );
    ensure!(
        guc["axioma"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str() == Some("axioma.placement_epoch"))),
        "tenant-guc.v1.json missing axioma.placement_epoch"
    );
    ensure!(
        sibling["required_claims"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str() == Some("sibling_policy_epoch"))),
        "sibling-auth.v1.json missing sibling_policy_epoch"
    );
    ensure!(
        spec["compatibility"]["numeric_equality_across_fields_valid"].as_bool() == Some(false),
        "numeric_equality_across_fields_valid must be false"
    );

    let cases = fixtures["cases"]
        .as_array()
        .context("resource-binding fixtures cases")?;
    let mut seen_ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().context("resource-binding case id")?;
        ensure!(seen_ids.insert(id.to_owned()), "duplicate case '{id}'");
        let actual = evaluate_resource_binding(spec, case)?;
        let expected = &case["expected"];
        ensure!(
            actual == *expected,
            "resource-binding case '{id}': expected={expected}, actual={actual}"
        );
    }

    for required in [
        "i2_baseline_all_versions_match",
        "i2_placement_epoch_4_to_5",
        "i2_policy_epoch_6_to_7",
        "i2_staff_epoch_9_to_10",
        "i2_route_only_12_to_13",
        "negative_numeric_equality_cross_field_policy_eq_route",
        "negative_unknown_context_version",
        "legacy_format_incomplete_missing_policy_and_staff",
        "legacy_format_complete_meaning_recovered",
        "negative_missing_current_binding_version",
        "negative_missing_current_placement_epoch",
        "negative_missing_current_policy_epoch",
        "negative_missing_current_staff_epoch",
        "negative_null_current_policy_epoch",
        "negative_missing_current_recovery_generation_when_requested",
        "legacy_format_missing_current_policy_epoch",
        "negative_resource_scope_mismatch_A_vs_B",
        "i2_retry_without_reconciliation_denied",
        "i2_retry_after_reconciliation_allowed",
    ] {
        ensure!(
            seen_ids.contains(required),
            "resource-binding fixtures missing required I2 case '{required}'"
        );
    }
    Ok(())
}
