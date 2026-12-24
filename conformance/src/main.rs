#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use axioma_core::{
    CurrencyCode, PrefixedUlid, WireMoney, canonicalize_jcs_value, div_rounded, jcs_sha256_hex,
    scan_json_strict,
};
use axioma_licensing::{
    EnvelopeSeqOutcome as Outcome, TrustedKeyRing, decode_ed25519_verifying_key_b64,
    evaluate_envelope_seq, parse_and_verify_axlic_for_product,
};
use axioma_paritone_migrate::validate_prefixes;
use base64::{Engine, engine::general_purpose::STANDARD};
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
    let active: Vec<&str> = assignments
        .iter()
        .filter(|a| {
            a["status"].as_str() == Some("active")
                && a["valid_from"].as_str().is_some_and(|from| from <= eval_at)
                && a["valid_until"].as_str().is_some_and(|until| eval_at < until)
        })
        .filter_map(|a| a["target_id"].as_str())
        .collect();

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

    for rule_name in ["zero_active", "multiple_active", "expired_or_inactive"] {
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

    let core_fields = ["binding_version", "placement_epoch", "policy_epoch", "staff_epoch"];
    for field in core_fields {
        if !req_v.get(field).is_some_and(Json::is_u64) {
            return as_reaction(if is_legacy {
                "legacy_incomplete"
            } else {
                "unknown_version"
            });
        }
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
        if let Some(current_val) = cur_v.get(field) {
            match req_v.get(field) {
                Some(req_val) if req_val == current_val => {}
                Some(_) => return as_reaction(reaction_key),
                None => return as_reaction("unknown_version"),
            }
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
    jsonschema::options()
        .should_validate_formats(true)
        .build(&read(&root.join("spec/v1/entitlement-snapshot.v1.json"))?)?;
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
    }
}
