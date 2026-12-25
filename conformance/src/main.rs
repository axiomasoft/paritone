#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use axioma_core::{
    CurrencyCode, PrefixedUlid, WireMoney, canonicalize_jcs_value, div_rounded, jcs_sha256_hex,
    scan_json_strict,
};
use axioma_licensing::{
    AxlicIssueParams, AxlicIssuerService, EnvelopeSeqOutcome as Outcome, InstanceContour,
    LeaseMode, TarifflerSignedSnapshotV1, TksSubmissionProvider, TrustedKeyRing,
    decode_ed25519_verifying_key_b64, evaluate_envelope_seq, parse_and_verify_axlic_for_product,
};
use axioma_paritone_migrate::validate_prefixes;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

mod pg19;

const DEFAULT_PG19_PACKAGES: &[&str] = &["tariffler", "billium-rust"];

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Offline,
    Pg19 { packages: Vec<String> },
}

fn parse_csv_packages(csv: &str, out: &mut Vec<String>) -> Result<()> {
    for part in csv.split(',') {
        let trimmed = part.trim();
        ensure!(!trimmed.is_empty(), "empty package name in --packages");
        if !out.iter().any(|p| p == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    ensure!(!out.is_empty(), "{}", pg19::usage());
    Ok(())
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Mode> {
    let mut iter = args.into_iter().skip(1);
    let Some(cmd) = iter.next() else {
        return Ok(Mode::Offline);
    };
    ensure!(cmd == "run", "{}", pg19::usage());

    let mut saw_pg19 = false;
    let mut packages = Vec::new();
    let mut saw_packages_flag = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--offline" => {}
            "--pg19" => saw_pg19 = true,
            "--packages" => {
                ensure!(!saw_packages_flag, "{}", pg19::usage());
                saw_packages_flag = true;
                let val = iter.next().with_context(|| pg19::usage())?;
                ensure!(!val.starts_with('-'), "{}", pg19::usage());
                parse_csv_packages(&val, &mut packages)?;
            }
            _ if arg.starts_with("--packages=") => {
                ensure!(!saw_packages_flag, "{}", pg19::usage());
                saw_packages_flag = true;
                let val = &arg["--packages=".len()..];
                parse_csv_packages(val, &mut packages)?;
            }
            _ => bail!("{}", pg19::usage()),
        }
    }

    if saw_pg19 {
        if !saw_packages_flag {
            packages = DEFAULT_PG19_PACKAGES
                .iter()
                .map(|pkg| (*pkg).to_string())
                .collect();
        }
        Ok(Mode::Pg19 { packages })
    } else {
        ensure!(!saw_packages_flag, "{}", pg19::usage());
        Ok(Mode::Offline)
    }
}

fn read(path: &Path) -> Result<Json> {
    let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
    scan_json_strict(&bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn sequence(input: &Json) -> Result<Json> {
    let mut state = &input["initialState"];
    let (mut results, mut events, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    for command in input["commands"].as_array().context("commands")? {
        let seq = command["seq"].as_i64().context("seq")?;
        results.push(
            match evaluate_envelope_seq(
                state["seq"].as_i64().context("stored")?,
                state["sha256"].as_str(),
                seq,
                command["sha256"].as_str().context("digest")?,
            ) {
                Outcome::AcceptedAdvance => {
                    state = command;
                    let id = format!("{}-{seq}", input["id_seed"].as_str().context("seed")?);
                    events.push(json!({"seq":seq,"id":id,"at":input["clock"]}));
                    "advance"
                }
                Outcome::IdempotentNoop => "noop",
                Outcome::ConflictQuarantine => {
                    errors.push("ENVELOPE_CONFLICT");
                    "reject"
                }
                Outcome::StaleRejected { .. } => {
                    errors.push("STALE_ENVELOPE_SEQ");
                    "reject"
                }
            },
        );
    }
    Ok(json!({"state":state,"events":events,"errors":errors,"results":results}))
}

fn verify(input: &Json) -> Option<Json> {
    let bytes = |i: usize| hex::decode(input[i].as_str()?).ok();
    let key = decode_ed25519_verifying_key_b64(&STANDARD.encode(bytes(0)?)).ok()?;
    let signature = ed25519_dalek::Signature::from_slice(&bytes(2)?).ok()?;
    key.verify_strict(&bytes(1)?, &signature).ok()?;
    Some(json!(true))
}

fn canonical(s: &str) -> Option<Json> {
    scan_json_strict(s.as_bytes()).ok()?;
    Some(json!(
        canonicalize_jcs_value(&serde_json::from_str(s).ok()?).ok()?
    ))
}

fn round(v: &Json) -> Option<Json> {
    let mode = axioma_core::RoundingMode::deserialize(&v[0]).ok()?;
    let result = div_rounded(v[1].as_i64()?.into(), v[2].as_i64()?.into(), mode).ok()?;
    Some(json!(result))
}

fn problem_json(root: &Path, code: &str) -> Result<Json> {
    Ok(json!({
        "status": read(&root.join("spec/v1/errors.json"))?[code],
        "error_code": code,
        "type": format!("urn:paritone:problem:{code}"),
        "title": code.replace('_', " "),
    }))
}

fn verify_axlic_v11(root: &Path, v: &Json, schema: &jsonschema::Validator) -> Result<Json> {
    static PRODUCT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new("^[a-z][a-z0-9_-]{1,31}$").expect("product code pattern")
    });
    let (Some(raw), Some(product), Some(keys)) = (
        v["envelopeJson"].as_str(),
        v["expectedProductCode"]
            .as_str()
            .filter(|s| PRODUCT.is_match(s)),
        v["trustedKeys"].as_object(),
    ) else {
        return problem_json(root, "INVALID_AXLIC");
    };
    let mut ring = TrustedKeyRing::empty();
    for (id, value) in keys {
        if let Some(raw_key) = value.as_str()
            && let Ok(key) = decode_ed25519_verifying_key_b64(raw_key)
        {
            ring.insert(id, key);
        }
    }
    // The SDK also supports legacy envelopes. Supply Paritone's strict v1.1 profile.
    match parse_and_verify_axlic_for_product(raw, &ring, Some(schema), product) {
        Ok(verified) => Ok(json!({
            "envelopeSeq": verified.envelope.payload.envelope_seq,
            "keyId": verified.envelope.key_id,
            "payloadSha256": verified.payload_sha256_hex,
            "productCode": verified.envelope.payload.product_code,
        })),
        Err(err) => {
            const TAMPER: &str = "axioma.license.clock_rollback_detected";
            let reason = err.violations.first().map(|v| v.code.as_str());
            let code = match (err.status, err.code.as_str(), reason) {
                (403, "axioma.license.product_mismatch", Some("PRODUCT_MISMATCH")) => {
                    "PRODUCT_MISMATCH"
                }
                (403, TAMPER, Some("INVALID_SIGNATURE")) => "INVALID_SIGNATURE",
                (403, TAMPER, Some("TAMPER_FAIL_CLOSED")) => "INVALID_AXLIC",
                (400, "axioma.validation.invalid_payload", None)
                | (422, "axioma.validation.unsafe_integer", None) => {
                    if scan_json_strict(raw.as_bytes()).is_err()
                        || serde_json::from_str::<Json>(raw).is_err()
                    {
                        "INVALID_JSON"
                    } else {
                        "INVALID_AXLIC"
                    }
                }
                _ => return Err(err.into()),
            };
            problem_json(root, code)
        }
    }
}

fn validate_identifier_registry(registry: &Json) -> Result<()> {
    let obj = registry
        .as_object()
        .context("identifier-registry.v1.json must be a JSON object")?;
    ensure!(
        !obj.is_empty(),
        "identifier-registry.v1.json must not be empty"
    );

    let mut prefixes = Vec::with_capacity(obj.len());
    let mut seen_lower = BTreeSet::new();
    let mut seen_domains = BTreeSet::new();

    for (prefix, domain_val) in obj {
        let Some(stem) = prefix.strip_suffix('_') else {
            bail!("INVALID_PREFIX: '{prefix}' must end with '_'");
        };
        let valid_stem = stem == "op"
            || ((3..=4).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_lowercase()));
        ensure!(
            valid_stem,
            "INVALID_PREFIX: '{prefix}' must be 3-4 lowercase ASCII letters + '_' (or 'op_')"
        );
        ensure!(
            seen_lower.insert(prefix.to_ascii_lowercase()),
            "PREFIX_COLLISION: duplicate prefix '{prefix}'"
        );
        let domain = domain_val
            .as_str()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .with_context(|| format!("invalid domain label for prefix '{prefix}'"))?;
        ensure!(
            seen_domains.insert(domain.to_string()),
            "PREFIX_COLLISION: duplicate domain label '{domain}' for '{prefix}'"
        );
        prefixes.push(prefix.clone());
    }

    validate_prefixes(&prefixes, &[])?;
    Ok(())
}

fn validate_tenant_guc_spec(guc: &Json) -> Result<()> {
    let obj = guc
        .as_object()
        .context("tenant-guc.v1.json must be a JSON object")?;
    for required_profile in ["axioma", "billium", "airesto"] {
        ensure!(
            obj.contains_key(required_profile),
            "tenant-guc.v1.json missing product GUC profile '{required_profile}'"
        );
    }
    for (profile, vars_val) in obj {
        ensure!(
            !profile.is_empty()
                && profile
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "invalid tenant-guc profile '{profile}'"
        );
        let vars = vars_val
            .as_array()
            .with_context(|| format!("tenant-guc profile '{profile}' must be an array"))?;
        ensure!(
            !vars.is_empty(),
            "tenant-guc profile '{profile}' must not be empty"
        );
        let prefix = format!("{profile}.");
        let mut seen = BTreeSet::new();
        for item in vars {
            let s = item
                .as_str()
                .with_context(|| format!("non-string GUC in '{profile}'"))?;
            ensure!(
                s.starts_with(&prefix) && s.len() > prefix.len(),
                "GUC '{s}' in profile '{profile}' must start with '{prefix}'"
            );
            ensure!(
                seen.insert(s.to_string()),
                "duplicate GUC '{s}' in profile '{profile}'"
            );
        }
    }
    Ok(())
}

fn validate_sibling_auth_spec(sibling: &Json) -> Result<()> {
    ensure!(
        sibling["spec"].as_str() == Some("axioma.sibling-auth.v1"),
        "sibling-auth.v1.json missing spec marker"
    );
    ensure!(
        sibling["header"]["canonical"].as_str() == Some("X-Axioma-Sibling-Token"),
        "sibling-auth.v1.json canonical header must be X-Axioma-Sibling-Token"
    );
    let aliases = sibling["header"]["transition_aliases"]
        .as_array()
        .context("sibling-auth.v1.json header.transition_aliases must be an array")?;
    ensure!(
        aliases
            .iter()
            .any(|a| a.as_str() == Some("X-Sibling-Token")),
        "sibling-auth.v1.json must document transition alias X-Sibling-Token"
    );
    Ok(())
}

fn evaluate_identifier_binding(spec: &Json, eval_at: &str, case: &Json) -> Result<Json> {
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
            case["source_id"].is_null() && case["assignments"].as_array().is_some_and(Vec::is_empty),
            "explicit central mode must not carry source_id or assignments"
        );
        return as_outcome("explicit_central", Some("global"));
    }

    let source_id = case["source_id"].as_str().context("case source_id")?;
    if matches!(source_id, "global" | "system") {
        return as_outcome("reserved_local_id", None);
    }

    let expected_ns = case["expected_namespace"].as_str();
    let actual_ns = case["actual_namespace"].as_str();
    if expected_ns != actual_ns {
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
            && a["valid_until"].as_str().is_some_and(|until| eval_at < until);
        if !is_active_window {
            continue;
        }

        // Validate ownership, required fields, version, and target type/prefix BEFORE counting
        // so incomplete or substituted active assignments can never collapse into one allowed target.
        if link_type == "external_uuid" {
            let ext_ok = a.get("external_id").and_then(Json::as_str) == Some(source_id);
            if !ext_ok {
                return as_outcome("invalid_binding", None);
            }
        } else {
            let lt_ok = a.get("link_type").and_then(Json::as_str) == Some(link_type);
            let src_ok = a.get("source_id").and_then(Json::as_str) == Some(source_id);
            if !lt_ok || !src_ok {
                return as_outcome("invalid_binding", None);
            }
        }

        let version = match a.get("binding_version").and_then(Json::as_u64) {
            Some(v) if v > 0 => v,
            _ => return as_outcome("invalid_binding", None),
        };
        if let Some(exp_v) = expected_version
            && exp_v.as_u64() != Some(version)
        {
            return as_outcome("invalid_binding", None);
        }

        let target_type = match a.get("target_type").and_then(Json::as_str) {
            Some(tt) => tt,
            None => return as_outcome("invalid_binding", None),
        };
        let target_spec = match spec["link_types"].get(target_type) {
            Some(ts) => ts,
            None => return as_outcome("invalid_binding", None),
        };
        let target_id = match a.get("target_id").and_then(Json::as_str) {
            Some(tid) if !tid.is_empty() => tid,
            _ => return as_outcome("invalid_binding", None),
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

fn validate_identifier_bindings(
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
                let expected_domain = registry
                    .get(prefix)
                    .and_then(Json::as_str)
                    .with_context(|| format!("prefix '{prefix}' absent from identifier-registry.v1.json"))?;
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
    let mut coverage: std::collections::BTreeMap<String, BTreeSet<usize>> =
        std::collections::BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().context("binding fixture case id")?;
        ensure!(seen_ids.insert(id.to_string()), "duplicate binding case '{id}'");
        let actual = evaluate_identifier_binding(bindings, eval_at, case)?;
        let expected = &case["expected"];
        ensure!(
            actual == *expected,
            "identifier-bindings case '{id}': expected={expected}, actual={actual}"
        );
        if case["mode"].as_str() == Some("tenant")
            && case["expected_namespace"] == case["actual_namespace"]
            && !matches!(case["source_id"].as_str(), Some("global" | "system"))
            && !case["id"].as_str().is_some_and(|cid| cid.starts_with("negative_"))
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
                        && a["valid_until"].as_str().is_some_and(|until| eval_at < until)
                })
                .count();
            coverage
                .entry(link_type.to_string())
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
            && let Some(req_fields) = bindings["link_types"][link_type]["required_binding_fields"].as_array()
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

fn evaluate_resource_binding(spec: &Json, case: &Json) -> Result<Json> {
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

    // Every mandatory version field MUST be present as an integer on BOTH sides
    // before any comparison runs; unknown/missing current values always forbid writes.
    let core_fields = ["binding_version", "placement_epoch", "policy_epoch", "staff_epoch"];
    for field in core_fields {
        if !req_v.get(field).is_some_and(Json::is_u64)
            || !cur_v.get(field).is_some_and(Json::is_u64)
        {
            return as_reaction(missing_reaction);
        }
    }

    // Distinguish two resource assignments even when numeric version counters match.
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

    let checks = [
        ("placement_epoch", "placement_changed"),
        ("recovery_generation", "recovery_generation_changed"),
        ("policy_epoch", "policy_changed"),
        ("staff_epoch", "staff_changed"),
        ("venue_authority_epoch", "venue_authority_changed"),
        ("binding_version", "route_changed"),
    ];
    for (field, reaction_key) in checks {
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

fn validate_resource_binding(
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
        guc["axioma"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("axioma.placement_epoch"))),
        "tenant-guc.v1.json missing axioma.placement_epoch"
    );
    ensure!(
        sibling["required_claims"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("sibling_policy_epoch"))),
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
        ensure!(seen_ids.insert(id.to_string()), "duplicate case '{id}'");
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

fn adapt(root: &Path, kind: &str, v: &Json, axlic: &jsonschema::Validator) -> Result<Json> {
    let s = v.as_str().unwrap_or_default();
    let iso = || read(&root.join("spec/v1/iso4217-active.json"));
    let (result, code) = match kind {
        "EnvelopeSequence" => return sequence(v),
        "AxlicV11" => return verify_axlic_v11(root, v, axlic),
        "WireMoney" => {
            let currencies = iso()?;
            let money = WireMoney::deserialize(v)
                .ok()
                .filter(|m| currencies.get(m.currency.as_str()).is_some());
            (
                money
                    .map(|m| axioma_core::canonicalize_jcs_string(&m))
                    .transpose()?
                    .map(Json::String),
                "INVALID_MONEY",
            )
        }
        "Iso4217" => (
            CurrencyCode::parse(s)
                .ok()
                .and(iso()?.get(s).map(|n| json!(n))),
            "INVALID_CURRENCY",
        ),
        "RoundingMode" => (round(v), "INVALID_ROUNDING"),
        "Rfc8785Jcs" => (canonical(s), "INVALID_JSON"),
        "Ed25519" => (verify(v), "INVALID_SIGNATURE"),
        "TenantGuc" => (
            read(&root.join("spec/v1/tenant-guc.v1.json"))?
                .get(s)
                .map(|p| json!(p)),
            "INVALID_PROFILE",
        ),
        "PrefixedUlid" => {
            let registry = read(&root.join("spec/v1/identifier-registry.v1.json"))?;
            // SDK prefixes start at three letters. Check the op_ suffix through the same parser.
            let parsed = match s.strip_prefix("op_") {
                Some(body) => PrefixedUlid::parse(&format!("opr_{body}")),
                None => PrefixedUlid::parse(s),
            };
            let domain = parsed.ok().and_then(|_| registry.get(&s[..=s.find('_')?]));
            (domain.map(|d| json!(d)), "INVALID_ULID")
        }
        "EventEnvelope" => {
            let valid = jsonschema::options()
                .should_validate_formats(true)
                .build(&read(&root.join("spec/v1/event-envelope.v1.json"))?)?
                .is_valid(v);
            (valid.then(|| json!(true)), "INVALID_EVENT")
        }
        _ => anyhow::bail!("unknown primitive: {kind}"),
    };
    if let Some(result) = result {
        return Ok(result);
    }
    problem_json(root, code)
}

fn validate_entitlement_snapshot_profiles(
    profiles_spec: &Json,
    profiles_schema: &Json,
    closed_schema: &Json,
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

    ensure!(
        profiles_spec["compatibility"]["preserves_closed_v1_bytes"].as_bool() == Some(true),
        "preserves_closed_v1_bytes must be true"
    );
    ensure!(
        profiles_spec["compatibility"]["allow_silent_key_rename"].as_bool() == Some(false),
        "allow_silent_key_rename must be false"
    );
    ensure!(
        profiles_spec["compatibility"]["allow_silent_profile_fallback"].as_bool() == Some(false),
        "allow_silent_profile_fallback must be false"
    );
    ensure!(
        profiles_spec["compatibility"]["compatibility_declared_before_s04"].as_bool()
            == Some(false),
        "compatibility_declared_before_s04 must be false"
    );
    ensure!(
        profiles_spec["compatibility"]["unknown_format_policy"].as_str()
            == Some("reject_fail_closed"),
        "unknown_format_policy must be reject_fail_closed"
    );
    ensure!(
        closed_schema["additionalProperties"].as_bool() == Some(false)
            && closed_schema["properties"]["payload"]["additionalProperties"].as_bool()
                == Some(false)
            && closed_schema["properties"]["payload"]["properties"]["quotas"]
                ["additionalProperties"]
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
    let vk = decode_ed25519_verifying_key_b64(pub_b64)
        .map_err(|e| anyhow::anyhow!("invalid fixture signing_public_key_b64: {e}"))?;
    let mut ring = TrustedKeyRing::empty();
    ring.insert(key_id, vk);
    let issuer = AxlicIssuerService::new("issuer-y3-test", SigningKey::from_bytes(&[7u8; 32]), ring);

    let base_params = AxlicIssueParams {
        product_code: Some("aifina".to_owned()),
        edition: None,
        envelope_id: "ext_01JEC9P0A4B8C2D6E1F5G9H3JN".to_owned(),
        previous_envelope_seq: 0,
        issued_at: "2026-12-15T10:05:00Z".to_owned(),
        contour: InstanceContour::CorpHolding,
        instance_id: Some("inst_01JEC9Q7K1M4N8P2R6S9T3V5WX".to_owned()),
        lease_mode: LeaseMode::MonthlyCloudSlice,
        expires_at: Some("2027-12-15T23:59:59Z".to_owned()),
        paid_through_period: Some("2027-12".to_owned()),
        grace_days: 14,
        warn_before_days: 14,
        monotonic_clock_anchor_epoch_sec: 1_797_329_100,
        hw_binding: None,
        hub_identity_pub_key: None,
        online_lease_until: None,
        activation_hold_until: None,
        rebind_lineage_parent: None,
        channels: vec![],
        updates_until: "2027-12-15T23:59:59Z".to_owned(),
        law_watch_deltas_enabled: false,
        tks_submission_provider: TksSubmissionProvider::OfflineXmlPdf417Only,
        tks_submission_orgs_quota: 0,
    };

    let cases = fixtures["cases"].as_array().context("y3 fixture cases")?;
    let mut seen_ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().context("y3 case id")?;
        ensure!(seen_ids.insert(id.to_string()), "duplicate y3 case '{id}'");
        let raw_json = case["raw_json"].as_str().context("y3 raw_json")?;
        let raw_sha = case["raw_sha256"].as_str().context("y3 raw_sha256")?;
        let parsed: Json = serde_json::from_str(raw_json)
            .with_context(|| format!("y3 case '{id}' invalid raw_json"))?;
        ensure!(
            jcs_sha256_hex(&parsed)? == raw_sha,
            "y3 case '{id}' jcs sha256 mismatch against raw_sha256"
        );

        let exp_closed = case["closed_schema_valid"]
            .as_bool()
            .context("closed_schema_valid")?;
        let exp_php_ext = case["php_extended_schema_valid"]
            .as_bool()
            .context("php_extended_schema_valid")?;
        let exp_rust = case["rust_erp_sdk_accepts"]
            .as_bool()
            .context("rust_erp_sdk_accepts")?;

        let act_closed = closed_validator.is_valid(&parsed);
        let act_php_ext = php_ext_validator.is_valid(&parsed);
        ensure!(
            act_closed == exp_closed,
            "y3 case '{id}': closed_schema_valid expected={exp_closed}, actual={act_closed}"
        );
        ensure!(
            act_php_ext == exp_php_ext,
            "y3 case '{id}': php_extended_schema_valid expected={exp_php_ext}, actual={act_php_ext}"
        );

        let rust_res = serde_json::from_str::<TarifflerSignedSnapshotV1>(raw_json)
            .map_err(|e| format!("deserialize: {e}"))
            .and_then(|snap| {
                issuer
                    .compile_and_sign(&snap, &base_params)
                    .map(|compiled| (snap, compiled))
                    .map_err(|e| format!("compile_and_sign: {e}"))
            });
        let act_rust = rust_res.is_ok();
        ensure!(
            act_rust == exp_rust,
            "y3 case '{id}': rust_erp_sdk_accepts expected={exp_rust}, actual={act_rust}, err={:?}",
            rust_res.as_ref().err()
        );

        if let (Ok((snap, _)), Some(exp_fields)) = (rust_res, case["expected_fields"].as_object()) {
            ensure!(
                snap.payload.account_id
                    == exp_fields["account_id"].as_str().context("exp account_id")?,
                "y3 case '{id}': account_id mismatch"
            );
            ensure!(
                snap.payload.assignment_revision_id
                    == exp_fields["assignment_revision_id"]
                        .as_str()
                        .context("exp assignment_revision_id")?,
                "y3 case '{id}': assignment_revision_id mismatch"
            );
            ensure!(
                snap.payload.policy_epoch
                    == exp_fields["policy_epoch"]
                        .as_i64()
                        .context("exp policy_epoch")?,
                "y3 case '{id}': policy_epoch mismatch"
            );
            ensure!(
                snap.payload.scope_key.as_deref() == exp_fields["scope_key"].as_str(),
                "y3 case '{id}': scope_key mismatch"
            );
            ensure!(
                snap.payload.product_code.as_deref() == exp_fields["product_code"].as_str(),
                "y3 case '{id}': product_code mismatch"
            );
            ensure!(
                snap.payload.edition.as_deref() == exp_fields["edition"].as_str(),
                "y3 case '{id}': edition mismatch"
            );
            let exp_slots: BTreeSet<String> = exp_fields["active_slots"]
                .as_array()
                .context("exp active_slots")?
                .iter()
                .map(|v| v.as_str().context("slot str").map(ToOwned::to_owned))
                .collect::<Result<_>>()?;
            ensure!(
                snap.payload.active_slots == exp_slots,
                "y3 case '{id}': active_slots mismatch"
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

fn run_offline(root: &Path) -> Result<()> {
    let manifest = read(&root.join("paritone.json"))?;
    ensure!(jsonschema::is_valid(
        &read(&root.join("schemas/paritone.schema.json"))?,
        &manifest
    ));
    jsonschema::validator_for(&read(
        &root.join("schemas/migrations.manifest.v1.schema.json"),
    )?)?;
    let axlic = jsonschema::options()
        .should_validate_formats(true)
        .build(&read(&root.join("schemas/axlic.v1.1.schema.json"))?)?;
    let closed_snapshot_schema = read(&root.join("spec/v1/entitlement-snapshot.v1.json"))?;
    jsonschema::options()
        .should_validate_formats(true)
        .build(&closed_snapshot_schema)?;
    validate_entitlement_snapshot_profiles(
        &read(&root.join("spec/v1/entitlement-snapshot-profiles.v1.json"))?,
        &read(&root.join("schemas/entitlement-snapshot-profiles.v1.schema.json"))?,
        &closed_snapshot_schema,
        &read(&root.join("schemas/entitlement-snapshot-php-extended.v1.schema.json"))?,
        &read(&root.join("fixtures/v1/entitlement-snapshot-y3.v1.json"))?,
    )?;
    let registry = read(&root.join("spec/v1/identifier-registry.v1.json"))?;
    validate_identifier_registry(&registry)?;
    validate_identifier_bindings(
        &read(&root.join("spec/v1/identifier-bindings.v1.json"))?,
        &read(&root.join("schemas/identifier-bindings.v1.schema.json"))?,
        &registry,
        &read(&root.join("fixtures/v1/identifier-bindings.v1.json"))?,
    )?;
    let guc = read(&root.join("spec/v1/tenant-guc.v1.json"))?;
    let sibling = read(&root.join("spec/v1/sibling-auth.v1.json"))?;
    validate_tenant_guc_spec(&guc)?;
    validate_sibling_auth_spec(&sibling)?;
    validate_resource_binding(
        &read(&root.join("spec/v1/resource-binding.v1.json"))?,
        &read(&root.join("schemas/resource-binding.v1.schema.json"))?,
        &guc,
        &sibling,
        &read(&root.join("fixtures/v1/resource-binding.v1.json"))?,
    )?;
    for required in [
        "WireMoney",
        "PrefixedUlid",
        "Iso4217",
        "RoundingMode",
        "Rfc8785Jcs",
        "Ed25519",
        "TenantGuc",
        "EventEnvelope",
        "AxlicV11",
        "EnvelopeSequence",
    ] {
        ensure!(
            manifest["fixtures"].get(required).is_some(),
            "missing {required}"
        );
    }
    let behavior = jsonschema::validator_for(&read(&root.join("schemas/behavior.schema.json"))?)?;
    let mut php = Command::new("php")
        .arg(root.join("conformance/adapter.php"))
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut writer = php.stdin.take().context("PHP stdin")?;
    let mut lines = BufReader::new(php.stdout.take().context("PHP stdout")?).lines();
    let mut total = 0;
    let mut cases = std::collections::BTreeSet::new();
    for (kind, count) in manifest["fixtures"].as_object().context("fixtures")? {
        let scenario = kind == "EnvelopeSequence";
        let dir = if scenario { "behavior" } else { "wire" };
        let file = read(&root.join(format!("fixtures/v1/{dir}/{kind}.json")))?;
        let rows = file.as_array().context("rows")?;
        ensure!(count == rows.len(), "{kind} count mismatch");
        for row in rows {
            let (id, input, golden) = if scenario {
                ensure!(behavior.is_valid(row), "invalid scenario");
                (
                    "sequence",
                    json!({"initialState":row["initialState"],"commands":row["commands"],"id_seed":row["id_seed"],"clock":row["clock"]}),
                    json!({"state":row["expectedNormalizedState"],"results":row["expectedResults"],"events":row["expectedEvents"],"errors":row["expectedErrorCodes"]}),
                )
            } else {
                (
                    row[0].as_str().context("case id")?,
                    json!(row[1]),
                    json!(row[2]),
                )
            };
            ensure!(
                cases.insert(format!("{kind}/{id}")),
                "duplicate {kind} {id}"
            );
            let request = serde_json_canonicalizer::to_string(&(kind, &input))?;
            writeln!(writer, "{request}")?;
            let response = lines.next().context("PHP stopped")??;
            let rust = adapt(root, kind, &input, &axlic)?;
            let digest = jcs_sha256_hex(&golden)?;
            ensure!(
                response == canonicalize_jcs_value(&golden)?
                    && rust == golden
                    && jcs_sha256_hex(&rust)? == digest,
                "{kind} {id}: PHP={response} Golden={golden} Rust={rust}"
            );
            total += 1;
        }
    }
    drop(writer);
    ensure!(php.wait()?.success() && lines.next().is_none());
    println!("{total} cases: PHP === Golden === Rust");
    Ok(())
}

fn main() -> Result<()> {
    let mode = match parse_args(std::env::args()) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    let root = pg19::resolve_paritone_root()?;
    match mode {
        Mode::Offline => run_offline(&root),
        Mode::Pg19 { packages } => pg19::run_pg19(&root, &packages),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn sha256_hex(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    fn write_sample_pkg(root: &Path, prefix: &str, pkg_name: &str, with_behavior: bool) {
        let sql_dir = root.join("migrations/pg19");
        std::fs::create_dir_all(&sql_dir).unwrap();
        let sql = format!("CREATE TABLE {prefix}items (id integer PRIMARY KEY);");
        std::fs::write(sql_dir.join("001_init.sql"), &sql).unwrap();
        let manifest = json!({
            "format": "paritone-migrations.v1",
            "package_name": pkg_name,
            "schema_namespace": "public",
            "dialect": "pg19",
            "owned_prefixes": [prefix],
            "owner_runtime": "php",
            "min_reader_version": "0.1.0",
            "min_writer_version": "0.1.0",
            "migrations": [{
                "version": 1,
                "file": "001_init.sql",
                "sha256": sha256_hex(&sql)
            }]
        });
        std::fs::write(
            root.join("migrations/manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        if with_behavior {
            let beh = root.join("spec/v1/behavior");
            std::fs::create_dir_all(&beh).unwrap();
            let scenario = json!({
                "clock": "2026-12-01T00:00:00Z",
                "id_seed": "res",
                "initialState": {"held": "0"},
                "commands": [{"op": "reserve"}, {"op": "fail"}],
                "expectedResults": ["succeeded", "reject"],
                "expectedNormalizedState": {"held": "10"},
                "expectedEvents": [{"type": "reservation.held"}],
                "expectedErrorCodes": ["INSUFFICIENT_QUOTA"]
            });
            std::fs::write(
                beh.join("reserve.json"),
                serde_json::to_string(&scenario).unwrap(),
            )
            .unwrap();
            let pj = json!({
                "package": pkg_name,
                "version": "v1",
                "migrations": "migrations/manifest.json",
                "fixtures": {"reserve": 1}
            });
            std::fs::write(
                root.join("paritone.json"),
                serde_json::to_string(&pj).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn cli_parses_offline_and_pg19_modes() {
        assert_eq!(parse_args(args(&["bin"])).unwrap(), Mode::Offline);
        assert_eq!(parse_args(args(&["bin", "run"])).unwrap(), Mode::Offline);
        assert_eq!(
            parse_args(args(&["bin", "run", "--offline"])).unwrap(),
            Mode::Offline
        );
        assert_eq!(
            parse_args(args(&["bin", "run", "--pg19"])).unwrap(),
            Mode::Pg19 {
                packages: vec!["tariffler".into(), "billium-rust".into()]
            }
        );
        assert_eq!(
            parse_args(args(&["bin", "run", "--pg19", "--packages", "tariffler"])).unwrap(),
            Mode::Pg19 {
                packages: vec!["tariffler".into()]
            }
        );
        assert_eq!(
            parse_args(args(&[
                "bin",
                "run",
                "--packages=tariffler, billium-rust",
                "--pg19"
            ]))
            .unwrap(),
            Mode::Pg19 {
                packages: vec!["tariffler".into(), "billium-rust".into()]
            }
        );
        for bad in [
            vec!["bin", "bad"],
            vec!["bin", "run", "--packages", "tariffler"],
            vec!["bin", "run", "--pg19", "--packages"],
            vec!["bin", "run", "--pg19", "--packages", ""],
            vec!["bin", "run", "--pg19", "--packages", "a,"],
            vec!["bin", "run", "--unknown"],
        ] {
            assert!(parse_args(bad.into_iter().map(String::from).collect::<Vec<_>>()).is_err());
        }
    }

    #[test]
    fn locates_packages_by_override_pwd_worktree_and_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path();
        let paritone = workspace.join("paritone");
        let sibling = workspace.join("tariffler");
        let worktree = workspace.join("W1-M1c-tariffler");
        let override_dir = workspace.join("custom");
        for d in [&paritone, &sibling, &worktree, &override_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            worktree.join("paritone.json"),
            r#"{"package":"axiomasoft/tariffler","version":"v1","fixtures":{"reserve":1}}"#,
        )
        .unwrap();

        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &worktree, &paritone, Some(&override_dir))
                .unwrap(),
            override_dir
        );
        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &worktree, &paritone, None).unwrap(),
            worktree
        );
        assert_eq!(
            pg19::locate_package_dir("tariffler", 1, &paritone, &paritone, None).unwrap(),
            sibling
        );
        assert!(pg19::locate_package_dir("missing-pkg", 1, &paritone, &paritone, None).is_err());
    }

    #[test]
    fn validates_package_manifest_prefixes_and_behavior_specs() {
        let paritone_root = pg19::resolve_paritone_root().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let pkg_a = tmp.path().join("pkg-a");
        let pkg_b = tmp.path().join("pkg-b");
        write_sample_pkg(&pkg_a, "trf_", "axiomasoft/pkg-a", true);
        write_sample_pkg(&pkg_b, "trf_sub_", "axiomasoft/pkg-b", false);

        let mut prefixes = Vec::new();
        let validated =
            pg19::validate_package("pkg-a", &pkg_a, &paritone_root, &mut prefixes).unwrap();
        assert_eq!(validated.step_count, 1);
        assert_eq!(validated.behavior_count, 1);
        assert_eq!(prefixes, vec!["trf_"]);

        let err = pg19::validate_package("pkg-b", &pkg_b, &paritone_root, &mut prefixes)
            .err()
            .unwrap();
        assert!(err.to_string().contains("PREFIX_COLLISION"), "{err}");

        // Reject malformed behavior spec (error code count mismatch).
        let bad_beh = json!({
            "clock": "2026-12-01T00:00:00Z",
            "id_seed": "res",
            "initialState": {"held": "0"},
            "commands": [{"op": "reserve"}],
            "expectedResults": ["succeeded"],
            "expectedNormalizedState": {"held": "10"},
            "expectedEvents": [],
            "expectedErrorCodes": ["UNEXPECTED"]
        });
        std::fs::write(
            pkg_a.join("spec/v1/behavior/reserve.json"),
            serde_json::to_string(&bad_beh).unwrap(),
        )
        .unwrap();
        let mut p2 = Vec::new();
        assert!(pg19::validate_package("pkg-a", &pkg_a, &paritone_root, &mut p2).is_err());
    }

    #[test]
    fn extracts_restricted_roles_from_sql() {
        let sql = vec![
            "SELECT 1 FROM pg_roles WHERE rolname = 'billium_app';".to_string(),
            "GRANT SELECT ON foo TO billium_app; GRANT ALL ON bar TO PUBLIC;".to_string(),
        ];
        assert_eq!(
            pg19::extract_restricted_roles(&sql).unwrap(),
            vec!["billium_app".to_string()]
        );
    }

    #[test]
    fn validates_identifier_registry_and_rejects_collisions() {
        let root = pg19::resolve_paritone_root().unwrap();
        let registry = read(&root.join("spec/v1/identifier-registry.v1.json")).unwrap();
        validate_identifier_registry(&registry).unwrap();

        for required in [
            "ses_", "brd_", "ven_", "slr_", "mnu_", "rcp_", "rord_", "rln_", "rsv_", "tbl_",
            "vst_", "bkg_", "ktk_", "lot_", "pat_", "fjb_", "dev_", "win_", "hld_", "dsp_", "mem_",
            "cpn_", "pts_",
        ] {
            assert!(
                registry[required].is_string(),
                "missing registered prefix {required}"
            );
        }

        let expected = json!({
            "gac_": "aiResto Guest Account", "ggr_": "aiResto GuestAccessGrant",
            "wrk_": "aiResto Worker", "wpr_": "aiResto WorkplaceProfile",
            "acg_": "aiResto Access Group", "abr_": "aiResto AccountingBridgeRecord",
            "req_": "aiResto OrderRequest", "prtn_": "aiResto OrderPortion", "bsh_": "aiResto BillShare",
            "bday_": "aiResto BusinessDay", "fshf_": "aiResto FiscalShift", "drws_": "aiResto DrawerSession",
            "shf_": "aiResto ShiftCloseSnapshot", "dis_": "aiResto Bank Dispute",
            "pyo_": "aiResto PaymentObligation", "pyp_": "aiResto PaymentOperation",
            "pob_": "aiResto Payout Batch", "pop_": "aiResto Payout",
        });
        for (prefix, domain) in expected.as_object().unwrap() {
            assert_eq!(&registry[prefix], domain, "{prefix}");
        }

        // Prefix collision (reserved prefix / duplicate domain / invalid length)
        let reserved = json!({"pg_x_": "Bad"});
        assert!(validate_identifier_registry(&reserved).is_err());

        let dup_domain = json!({"ses_": "Session", "ven_": "Session"});
        assert!(
            validate_identifier_registry(&dup_domain)
                .unwrap_err()
                .to_string()
                .contains("PREFIX_COLLISION")
        );

        let too_short = json!({"ab_": "Short"});
        assert!(
            validate_identifier_registry(&too_short)
                .unwrap_err()
                .to_string()
                .contains("INVALID_PREFIX")
        );

        let guc = read(&root.join("spec/v1/tenant-guc.v1.json")).unwrap();
        validate_tenant_guc_spec(&guc).unwrap();
        assert_eq!(
            guc["airesto"],
            json!(["airesto.venue_id", "airesto.seller_id"])
        );

        let sibling = read(&root.join("spec/v1/sibling-auth.v1.json")).unwrap();
        validate_sibling_auth_spec(&sibling).unwrap();
    }

    #[test]
    fn validates_identifier_bindings_and_rejects_ambiguous_or_substituted_links() {
        let root = pg19::resolve_paritone_root().unwrap();
        let registry = read(&root.join("spec/v1/identifier-registry.v1.json")).unwrap();
        let bindings = read(&root.join("spec/v1/identifier-bindings.v1.json")).unwrap();
        let schema = read(&root.join("schemas/identifier-bindings.v1.schema.json")).unwrap();
        let fixtures = read(&root.join("fixtures/v1/identifier-bindings.v1.json")).unwrap();

        validate_identifier_bindings(&bindings, &schema, &registry, &fixtures).unwrap();

        // Reject legacy registry domain drift.
        let mut bad_domain = bindings.clone();
        bad_domain["link_types"]["ten_"]["registry_domain"] = json!("Wrong Domain");
        assert!(validate_identifier_bindings(&bad_domain, &schema, &registry, &fixtures).is_err());

        // Reject auto-select or central fallback on ambiguous binding.
        let mut bad_rule = bindings.clone();
        bad_rule["resolution_rules"]["multiple_active"]["auto_select"] = json!(true);
        assert!(validate_identifier_bindings(&bad_rule, &schema, &registry, &fixtures).is_err());

        // Reject missing owner field.
        let mut missing_owner = bindings.clone();
        missing_owner["link_types"]["org_"]
            .as_object_mut()
            .unwrap()
            .remove("owner");
        assert!(validate_identifier_bindings(&missing_owner, &schema, &registry, &fixtures).is_err());

        // Reject prefix substitution fixture mutated to allow.
        let mut bad_fixture = fixtures.clone();
        let case = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "negative_prefix_substitution_ten_to_acc")
            .unwrap();
        case["expected"]["decision"] = json!("allow");
        assert!(validate_identifier_bindings(&bindings, &schema, &registry, &bad_fixture).is_err());

        // Reject ambiguous binding mutated to auto-select first org.
        let mut bad_ambig = fixtures.clone();
        let ambig_case = bad_ambig["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "external_uuid_two_active")
            .unwrap();
        ambig_case["expected"]["selected_target"] = json!("org_01ARZ3NDEKTSV4RRFFQ69G5FA1");
        assert!(validate_identifier_bindings(&bindings, &schema, &registry, &bad_ambig).is_err());

        // C01-01 regression: replacing target_id org_->acc_ on external_uuid_one_active MUST deny.
        let eval_at = fixtures["evaluation_at"].as_str().unwrap();
        let mut swapped_target = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_one_active")
            .unwrap()
            .clone();
        swapped_target["assignments"][0]["target_id"] = json!("acc_01ARZ3NDEKTSV4RRFFQ69G5FA1");
        let swapped_out = evaluate_identifier_binding(&bindings, eval_at, &swapped_target).unwrap();
        assert_eq!(swapped_out["decision"], json!("deny"));
        assert_eq!(swapped_out["error_code"], json!("PREFIX_SUBSTITUTION_FORBIDDEN"));
        assert_eq!(swapped_out["selected_target"], Json::Null);

        // C01-01 regression: dropping target_id from second active record MUST NOT collapse to 1 allowed.
        let mut partial_second = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_two_active")
            .unwrap()
            .clone();
        partial_second["assignments"][1]
            .as_object_mut()
            .unwrap()
            .remove("target_id");
        let partial_out = evaluate_identifier_binding(&bindings, eval_at, &partial_second).unwrap();
        assert_eq!(partial_out["decision"], json!("deny"));
        assert_eq!(partial_out["error_code"], json!("BINDING_INVALID"));
        assert_eq!(partial_out["selected_target"], Json::Null);

        // C01-01 regression: mismatched external_id or missing external_id MUST deny.
        let mut bad_ext = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "external_uuid_one_active")
            .unwrap()
            .clone();
        bad_ext["assignments"][0]["external_id"] = json!("01944b50-0000-7000-8000-000000009999");
        let ext_out = evaluate_identifier_binding(&bindings, eval_at, &bad_ext).unwrap();
        assert_eq!(ext_out["decision"], json!("deny"));
        assert_eq!(ext_out["error_code"], json!("BINDING_INVALID"));
    }

    #[test]
    fn validates_resource_binding_i2_and_rejects_version_conflation() {
        let root = pg19::resolve_paritone_root().unwrap();
        let spec = read(&root.join("spec/v1/resource-binding.v1.json")).unwrap();
        let schema = read(&root.join("schemas/resource-binding.v1.schema.json")).unwrap();
        let guc = read(&root.join("spec/v1/tenant-guc.v1.json")).unwrap();
        let sibling = read(&root.join("spec/v1/sibling-auth.v1.json")).unwrap();
        let fixtures = read(&root.join("fixtures/v1/resource-binding.v1.json")).unwrap();

        validate_resource_binding(&spec, &schema, &guc, &sibling, &fixtures).unwrap();

        // Reject allowing writes on route change.
        let mut bad_route = spec.clone();
        bad_route["change_reactions"]["route_changed"]["write_allowed"] = json!(true);
        assert!(validate_resource_binding(&bad_route, &schema, &guc, &sibling, &fixtures).is_err());

        // Reject conflating route change with policy reaction.
        let mut bad_fixture = fixtures.clone();
        let route_case = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "i2_route_only_12_to_13")
            .unwrap();
        route_case["expected"]["action"] = json!("reevaluate_authority");
        assert!(validate_resource_binding(&spec, &schema, &guc, &sibling, &bad_fixture).is_err());

        // Reject numeric equality across fields mutated to allow.
        let mut bad_num = fixtures.clone();
        let num_case = bad_num["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "negative_numeric_equality_cross_field_policy_eq_route")
            .unwrap();
        num_case["expected"]["decision"] = json!("allow");
        assert!(validate_resource_binding(&spec, &schema, &guc, &sibling, &bad_num).is_err());

        // Reject incomplete legacy format mutated to allow.
        let mut bad_legacy = fixtures.clone();
        let leg_case = bad_legacy["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "legacy_format_incomplete_missing_policy_and_staff")
            .unwrap();
        leg_case["expected"]["decision"] = json!("allow");
        assert!(validate_resource_binding(&spec, &schema, &guc, &sibling, &bad_legacy).is_err());

        // C02-01 regression: removing ANY mandatory field from current_versions MUST deny with write_allowed=false.
        let baseline = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "i2_baseline_all_versions_match")
            .unwrap();
        for field in ["binding_version", "placement_epoch", "policy_epoch", "staff_epoch"] {
            let mut missing_cur = baseline.clone();
            missing_cur["current_versions"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            let out = evaluate_resource_binding(&spec, &missing_cur).unwrap();
            assert_eq!(out["decision"], json!("deny"), "missing current {field}");
            assert_eq!(out["write_allowed"], json!(false), "missing current {field}");
            assert_eq!(out["error_code"], json!("UNKNOWN_CONTEXT_VERSION"), "missing current {field}");
        }

        // C02-01 regression: legacy with filled request fields but missing current policy_epoch MUST deny.
        let mut legacy_no_cur = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "legacy_format_complete_meaning_recovered")
            .unwrap()
            .clone();
        legacy_no_cur["current_versions"]
            .as_object_mut()
            .unwrap()
            .remove("policy_epoch");
        let legacy_out = evaluate_resource_binding(&spec, &legacy_no_cur).unwrap();
        assert_eq!(legacy_out["decision"], json!("deny"));
        assert_eq!(legacy_out["error_code"], json!("LEGACY_MEANING_INCOMPLETE"));
        assert_eq!(legacy_out["write_allowed"], json!(false));
    }

    #[test]
    fn validates_entitlement_snapshot_profiles_y3_and_rejects_invalid_or_unknown() {
        let root = pg19::resolve_paritone_root().unwrap();
        let closed_bytes = std::fs::read(root.join("spec/v1/entitlement-snapshot.v1.json")).unwrap();
        let closed_sha = sha256_hex(&String::from_utf8(closed_bytes.clone()).unwrap());
        let profiles_spec = read(&root.join("spec/v1/entitlement-snapshot-profiles.v1.json")).unwrap();
        let profiles_schema =
            read(&root.join("schemas/entitlement-snapshot-profiles.v1.schema.json")).unwrap();
        let closed_schema: Json = serde_json::from_slice(&closed_bytes).unwrap();
        let php_ext_schema =
            read(&root.join("schemas/entitlement-snapshot-php-extended.v1.schema.json")).unwrap();
        let fixtures = read(&root.join("fixtures/v1/entitlement-snapshot-y3.v1.json")).unwrap();

        assert_eq!(
            closed_sha,
            profiles_spec["compatibility"]["closed_schema_sha256"]
                .as_str()
                .unwrap()
        );
        validate_entitlement_snapshot_profiles(
            &profiles_spec,
            &profiles_schema,
            &closed_schema,
            &php_ext_schema,
            &fixtures,
        )
        .unwrap();

        // Exact raw byte SHA-256 verification for every fixture sample.
        for case in fixtures["cases"].as_array().unwrap() {
            let raw_json = case["raw_json"].as_str().unwrap();
            let raw_sha = case["raw_sha256"].as_str().unwrap();
            assert_eq!(sha256_hex(raw_json), raw_sha, "case {}", case["id"]);
        }

        // Negative: declaring compatibility before S04 must be rejected.
        let mut bad_spec = profiles_spec.clone();
        bad_spec["compatibility"]["compatibility_declared_before_s04"] = json!(true);
        assert!(
            validate_entitlement_snapshot_profiles(
                &bad_spec,
                &profiles_schema,
                &closed_schema,
                &php_ext_schema,
                &fixtures,
            )
            .is_err()
        );

        // Negative: opening closed v1 schema (additionalProperties: true) must be rejected.
        let mut opened_closed = closed_schema.clone();
        opened_closed["properties"]["payload"]["additionalProperties"] = json!(true);
        assert!(
            validate_entitlement_snapshot_profiles(
                &profiles_spec,
                &profiles_schema,
                &opened_closed,
                &php_ext_schema,
                &fixtures,
            )
            .is_err()
        );

        // Negative: accepting extra field in closed v1 fixture must fail validation.
        let mut bad_fixture = fixtures.clone();
        let extra = bad_fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["id"] == "y3_closed_paritone_v1_negative_extra_field")
            .unwrap();
        extra["closed_schema_valid"] = json!(true);
        assert!(
            validate_entitlement_snapshot_profiles(
                &profiles_spec,
                &profiles_schema,
                &closed_schema,
                &php_ext_schema,
                &bad_fixture,
            )
            .is_err()
        );
    }
}
