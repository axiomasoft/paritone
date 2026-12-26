//! Validator for `spec/v1/identifier-bindings.v1.json` (C01 ownership & cardinality contract).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde_json::{Value as Json, json};

/// Evaluates one identifier-binding fixture case fail-closed.
pub(crate) fn evaluate_identifier_binding(spec: &Json, eval_at: &str, case: &Json) -> Result<Json> {
    let mode = case["mode"].as_str().context("case mode")?;
    let rules = &spec["resolution_rules"];
    let as_outcome = |rule_name: &str, selected: Option<&str>| -> Result<Json> {
        let rule = rules
            .get(rule_name)
            .with_context(|| format!("missing resolution rule '{rule_name}'"))?;
        Ok(json!({
            "decision": rule["decision"],
            "error_code": rule.get("error_code").cloned().unwrap_or(Json::Null),
            "http_status": rule["http_status"],
            "requires_settings_selection": rule["requires_settings_selection"],
            "auto_select": rule["auto_select"],
            "fallback_to_central": rule["fallback_to_central"],
            "selected_target": selected,
        }))
    };

    if mode == "central" {
        ensure!(
            case["source_id"].is_null()
                && case["assignments"].as_array().is_some_and(Vec::is_empty),
            "explicit central mode must not carry source_id or assignments"
        );
        return as_outcome("explicit_central", Some("global"));
    }

    let source_id = case["source_id"].as_str().context("case source_id")?;
    if matches!(source_id, "global" | "system") {
        return as_outcome("reserved_local_id", None);
    }

    if case["expected_namespace"].as_str() != case["actual_namespace"].as_str() {
        return as_outcome("namespace_mismatch", None);
    }

    let link_type = case["link_type"].as_str().context("case link_type")?;
    let lt = spec["link_types"]
        .get(link_type)
        .with_context(|| format!("unknown link_type '{link_type}'"))?;
    if let Some(prefix) = lt["prefix"].as_str()
        && !source_id.starts_with(prefix)
    {
        return as_outcome("prefix_substitution", None);
    }

    let assignments = case["assignments"].as_array().context("case assignments")?;
    let expected_version = case.get("expected_binding_version");
    let mut active: Vec<&str> = Vec::new();
    for a in assignments {
        let is_active_window = a["status"].as_str() == Some("active")
            && a["valid_from"].as_str().is_some_and(|from| from <= eval_at)
            && a["valid_until"]
                .as_str()
                .is_some_and(|until| eval_at < until);
        if !is_active_window {
            continue;
        }

        if link_type == "external_uuid" {
            if a.get("external_id").and_then(Json::as_str) != Some(source_id) {
                return as_outcome("invalid_binding", None);
            }
        } else {
            let lt_ok = a.get("link_type").and_then(Json::as_str) == Some(link_type);
            let src_ok = a.get("source_id").and_then(Json::as_str) == Some(source_id);
            if !lt_ok || !src_ok {
                return as_outcome("invalid_binding", None);
            }
        }

        let Some(version) = a
            .get("binding_version")
            .and_then(Json::as_u64)
            .filter(|&v| v > 0)
        else {
            return as_outcome("invalid_binding", None);
        };
        if let Some(exp_v) = expected_version
            && exp_v.as_u64() != Some(version)
        {
            return as_outcome("invalid_binding", None);
        }

        let Some(target_type) = a.get("target_type").and_then(Json::as_str) else {
            return as_outcome("invalid_binding", None);
        };
        let Some(target_spec) = spec["link_types"].get(target_type) else {
            return as_outcome("invalid_binding", None);
        };
        let Some(target_id) = a
            .get("target_id")
            .and_then(Json::as_str)
            .filter(|tid| !tid.is_empty())
        else {
            return as_outcome("invalid_binding", None);
        };
        if let Some(target_prefix) = target_spec["prefix"].as_str()
            && !target_id.starts_with(target_prefix)
        {
            return as_outcome("prefix_substitution", None);
        }

        active.push(target_id);
    }

    match active.as_slice() {
        [] => as_outcome("zero_active", None),
        [only] => as_outcome("one_active", Some(only)),
        _ => as_outcome("multiple_active", None),
    }
}

/// Validates `identifier-bindings.v1.json` against its schema, registry, and fixture suite.
pub(crate) fn validate_identifier_bindings(
    bindings: &Json,
    schema: &Json,
    registry: &Json,
    fixtures: &Json,
) -> Result<()> {
    let validator = jsonschema::validator_for(schema)?;
    ensure!(
        validator.is_valid(bindings),
        "identifier-bindings.v1.json failed schema validation"
    );

    let link_types = bindings["link_types"]
        .as_object()
        .context("identifier-bindings link_types")?;
    for (name, entry) in link_types {
        match entry["prefix"].as_str() {
            Some(prefix) => {
                ensure!(
                    prefix == name,
                    "link_type '{name}' prefix '{prefix}' mismatch"
                );
                let expected_domain =
                    registry
                        .get(prefix)
                        .and_then(Json::as_str)
                        .with_context(|| {
                            format!("prefix '{prefix}' absent from identifier-registry.v1.json")
                        })?;
                ensure!(
                    entry["registry_domain"].as_str() == Some(expected_domain),
                    "link_type '{name}' registry_domain mismatch with identifier-registry.v1.json"
                );
            }
            None => {
                ensure!(
                    entry["registry_domain"].is_null(),
                    "external link_type '{name}' must have null registry_domain"
                );
            }
        }
    }

    for rule_name in [
        "zero_active",
        "multiple_active",
        "expired_or_inactive",
        "invalid_binding",
    ] {
        let rule = &bindings["resolution_rules"][rule_name];
        ensure!(
            rule["decision"].as_str() == Some("deny")
                && rule["auto_select"].as_bool() == Some(false)
                && rule["fallback_to_central"].as_bool() == Some(false),
            "resolution rule '{rule_name}' must fail closed without auto-select or central fallback"
        );
    }

    let eval_at = fixtures["evaluation_at"]
        .as_str()
        .context("identifier-bindings fixtures evaluation_at")?;
    let cases = fixtures["cases"]
        .as_array()
        .context("identifier-bindings fixtures cases")?;
    let mut coverage: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().context("binding fixture case id")?;
        ensure!(
            seen_ids.insert(id.to_owned()),
            "duplicate binding case '{id}'"
        );
        let actual = evaluate_identifier_binding(bindings, eval_at, case)?;
        let expected = &case["expected"];
        ensure!(
            actual == *expected,
            "identifier-bindings case '{id}': expected={expected}, actual={actual}"
        );
        if case["mode"].as_str() == Some("tenant")
            && case["expected_namespace"] == case["actual_namespace"]
            && !matches!(case["source_id"].as_str(), Some("global" | "system"))
            && !id.starts_with("negative_")
            && let Some(link_type) = case["link_type"].as_str()
            && bindings["link_types"][link_type]["prefix"]
                .as_str()
                .is_none_or(|p| case["source_id"].as_str().is_some_and(|s| s.starts_with(p)))
        {
            let active_count = case["assignments"]
                .as_array()
                .context("assignments")?
                .iter()
                .filter(|a| {
                    a["status"].as_str() == Some("active")
                        && a["valid_from"].as_str().is_some_and(|from| from <= eval_at)
                        && a["valid_until"]
                            .as_str()
                            .is_some_and(|until| eval_at < until)
                })
                .count();
            coverage
                .entry(link_type.to_owned())
                .or_default()
                .insert(active_count);
        }
    }

    for link_type in link_types.keys() {
        let seen = coverage.get(link_type);
        for count in [0usize, 1, 2] {
            ensure!(
                seen.is_some_and(|s| s.contains(&count)),
                "identifier-bindings fixtures missing {count}-active case for '{link_type}'"
            );
        }
    }
    for required in [
        "negative_target_prefix_mismatch_org_vs_acc",
        "negative_external_id_mismatch",
        "negative_missing_external_id",
        "negative_binding_version_mismatch",
        "negative_binding_version_zero",
        "negative_two_active_one_missing_target_id",
        "negative_assignment_link_type_mismatch",
        "negative_assignment_source_id_mismatch",
    ] {
        ensure!(
            seen_ids.contains(required),
            "identifier-bindings fixtures missing required negative case '{required}'"
        );
    }
    for case in cases {
        if case["expected"]["decision"].as_str() == Some("allow")
            && case["mode"].as_str() == Some("tenant")
            && let Some(link_type) = case["link_type"].as_str()
            && let Some(req_fields) =
                bindings["link_types"][link_type]["required_binding_fields"].as_array()
        {
            for a in case["assignments"].as_array().context("assignments")? {
                if a["status"].as_str() == Some("active") {
                    for f in req_fields {
                        let key = f.as_str().context("required field name")?;
                        ensure!(
                            a.get(key).is_some_and(|v| !v.is_null()),
                            "positive case '{}' missing required assignment field '{key}'",
                            case["id"]
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
