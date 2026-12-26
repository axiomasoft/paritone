//! Built-in 3-way `PHP === Golden === Rust` conformance runner for v1 (175) and v2 (680) corpora.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use jsonschema::Validator;
use paritone_core::{
    CurrencyCode, PrefixedUlid, ProblemDetails, RoundingMode, SpecRegistry, WireMoney,
    canonicalize_jcs_str, canonicalize_jcs_string, canonicalize_jcs_value, div_rounded,
    evaluate_envelope_sequence, jcs_sha256_hex, read_strict_json, validate_event_envelope,
    verify_axlic_v11, verify_strict,
};
use serde::Deserialize;
use serde_json::{Value as Json, json};

use crate::adapter_client::AdapterProcess;
use crate::cli::Corpus;
use crate::paths::php_adapter_path;

fn problem(reg: &SpecRegistry, code: &str) -> Json {
    ProblemDetails::new(code, reg.error_status(code)).to_json()
}

/// Executes one built-in Paritone primitive operation using `paritone-core`.
pub(crate) fn evaluate_builtin(
    reg: &SpecRegistry,
    axlic_validator: &Validator,
    kind: &str,
    v: &Json,
) -> Result<Json> {
    let s = v.as_str().unwrap_or_default();
    let (result, code) = match kind {
        "EnvelopeSequence" => return evaluate_envelope_sequence(v),
        "AxlicV11" => {
            let (Some(raw), Some(product), Some(keys_obj)) = (
                v.get("envelopeJson").and_then(Json::as_str),
                v.get("expectedProductCode").and_then(Json::as_str),
                v.get("trustedKeys").and_then(Json::as_object),
            ) else {
                return Ok(problem(reg, "INVALID_AXLIC"));
            };
            let keys: BTreeMap<String, String> = keys_obj
                .iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect();
            return Ok(
                match verify_axlic_v11(raw, &keys, product, axlic_validator) {
                    Ok(ok) => json!({
                        "envelopeSeq": ok.envelope_seq,
                        "keyId": ok.key_id,
                        "payloadSha256": ok.payload_sha256,
                        "productCode": ok.product_code,
                    }),
                    Err(err) => problem(reg, err.code()),
                },
            );
        }
        "WireMoney" => {
            let money = WireMoney::deserialize(v)
                .ok()
                .filter(|m| reg.currency_scale(m.currency.as_str()).is_some());
            (
                money
                    .map(|m| canonicalize_jcs_string(&m))
                    .transpose()?
                    .map(Json::String),
                "INVALID_MONEY",
            )
        }
        "Iso4217" => (
            CurrencyCode::parse(s)
                .ok()
                .and_then(|_| reg.currency_scale(s))
                .map(|n| json!(n)),
            "INVALID_CURRENCY",
        ),
        "RoundingMode" => {
            let res = (|| {
                let mode = RoundingMode::deserialize(&v[0]).ok()?;
                let n = i128::from(v[1].as_i64()?);
                let d = i128::from(v[2].as_i64()?);
                Some(json!(div_rounded(n, d, mode).ok()?))
            })();
            (res, "INVALID_ROUNDING")
        }
        "Rfc8785Jcs" => (
            canonicalize_jcs_str(s).ok().map(Json::String),
            "INVALID_JSON",
        ),
        "Ed25519" => {
            let ok = (|| {
                let key = hex::decode(v[0].as_str()?).ok()?;
                let msg = hex::decode(v[1].as_str()?).ok()?;
                let sig = hex::decode(v[2].as_str()?).ok()?;
                verify_strict(&key, &msg, &sig).then_some(json!(true))
            })();
            (ok, "INVALID_SIGNATURE")
        }
        "TenantGuc" => (
            reg.guc_profile(s).map(|vars| json!(vars)),
            "INVALID_PROFILE",
        ),
        "PrefixedUlid" => {
            let domain = PrefixedUlid::parse(s)
                .ok()
                .and_then(|u| reg.identifier_domain(u.prefix()));
            (domain.map(|d| json!(d)), "INVALID_ULID")
        }
        "EventEnvelope" => (
            validate_event_envelope(v).then_some(json!(true)),
            "INVALID_EVENT",
        ),
        "UlidBridge" => {
            let res = (|| {
                let prefix = v.get("prefix").and_then(Json::as_str)?;
                let uuid = v.get("uuid").and_then(Json::as_str)?;
                let ulid = paritone_core::uuid_to_prefixed_ulid(prefix, uuid).ok()?;
                let back = paritone_core::prefixed_ulid_to_uuid(prefix, &ulid).ok()?;
                Some(json!({ "ulid": ulid, "uuid": back }))
            })();
            (res, "INVALID_UUID")
        }
        _ => bail!("unknown primitive: {kind}"),
    };
    Ok(result.unwrap_or_else(|| problem(reg, code)))
}

/// Runs the selected built-in conformance corpus (v1, v2, or both).
pub(crate) fn run_offline(root: &Path, corpus: Corpus) -> Result<()> {
    let manifest = read_strict_json(&root.join("paritone.json"))?;
    let reg = SpecRegistry::load(&root.join("spec/v1"))?;
    let axlic_validator =
        jsonschema::options()
            .should_validate_formats(true)
            .build(&read_strict_json(
                &root.join("schemas/axlic.v1.1.schema.json"),
            )?)?;
    let behavior_validator =
        jsonschema::options()
            .should_validate_formats(true)
            .build(&read_strict_json(
                &root.join("schemas/behavior.schema.json"),
            )?)?;
    let wire_corpus_validator = jsonschema::validator_for(&read_strict_json(
        &root.join("schemas/wire-corpus.v1.schema.json"),
    )?)?;

    let adapter_cmd = vec![
        "php".to_owned(),
        php_adapter_path(root).to_string_lossy().into_owned(),
    ];
    let mut php = AdapterProcess::spawn("php", &adapter_cmd, root)?;

    if matches!(corpus, Corpus::V1 | Corpus::All) {
        let count = run_v1_corpus(
            root,
            &manifest,
            &reg,
            &axlic_validator,
            &behavior_validator,
            &wire_corpus_validator,
            &mut php,
        )?;
        println!("{count} cases: PHP === Golden === Rust");
    }

    if matches!(corpus, Corpus::V2 | Corpus::All) {
        let count = run_v2_corpus(
            root,
            &manifest,
            &reg,
            &axlic_validator,
            &wire_corpus_validator,
            &mut php,
        )?;
        println!("{count} v2 cases: PHP === Golden === Rust");
    }

    php.finish()
}

fn run_v1_corpus(
    root: &Path,
    manifest: &Json,
    reg: &SpecRegistry,
    axlic_validator: &Validator,
    behavior_validator: &Validator,
    wire_corpus_validator: &Validator,
    php: &mut AdapterProcess,
) -> Result<usize> {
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
            "missing required v1 fixture '{required}'"
        );
    }

    let mut total = 0usize;
    let mut seen = BTreeSet::new();
    for (kind, count_val) in manifest["fixtures"].as_object().context("fixtures")? {
        let scenario = kind == "EnvelopeSequence";
        let dir = if scenario { "behavior" } else { "wire" };
        let file = read_strict_json(&root.join(format!("fixtures/v1/{dir}/{kind}.json")))?;
        if !scenario {
            ensure!(
                wire_corpus_validator.is_valid(&file),
                "v1 fixture {kind}.json failed wire-corpus schema validation"
            );
        }
        let rows = file.as_array().context("rows")?;
        ensure!(count_val == rows.len(), "{kind} count mismatch");

        for row in rows {
            let (id, input, golden) = if scenario {
                ensure!(behavior_validator.is_valid(row), "invalid EnvelopeSequence");
                (
                    "sequence",
                    json!({
                        "initialState": row["initialState"],
                        "commands": row["commands"],
                        "id_seed": row["id_seed"],
                        "clock": row["clock"],
                    }),
                    json!({
                        "state": row["expectedNormalizedState"],
                        "results": row["expectedResults"],
                        "events": row["expectedEvents"],
                        "errors": row["expectedErrorCodes"],
                    }),
                )
            } else {
                (
                    row[0].as_str().context("case id")?,
                    row[1].clone(),
                    row[2].clone(),
                )
            };
            ensure!(
                seen.insert(format!("{kind}/{id}")),
                "duplicate v1 case {kind}/{id}"
            );
            verify_three_way(php, reg, axlic_validator, kind, id, &input, &golden)?;
            total += 1;
        }
    }
    Ok(total)
}

fn run_v2_corpus(
    root: &Path,
    manifest: &Json,
    reg: &SpecRegistry,
    axlic_validator: &Validator,
    wire_corpus_validator: &Validator,
    php: &mut AdapterProcess,
) -> Result<usize> {
    let v2 = manifest["v2_fixtures"]
        .as_object()
        .context("paritone.json missing v2_fixtures")?;
    let mut total = 0usize;
    let mut seen = BTreeSet::new();

    for (kind, count_val) in v2 {
        let path = root.join(format!("fixtures/v2/wire/{kind}.json"));
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        // v2 RoundingMode vectors legitimately carry unquoted i64 literals like 9007199254740993.
        let file: Json = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", path.display()))?;
        ensure!(
            wire_corpus_validator.is_valid(&file),
            "v2 fixture {kind}.json failed wire-corpus schema validation"
        );
        let rows = file.as_array().context("v2 rows")?;
        ensure!(count_val == rows.len(), "v2 {kind} count mismatch");

        for row in rows {
            let id = row[0].as_str().context("case id")?;
            ensure!(
                seen.insert(format!("v2/{kind}/{id}")),
                "duplicate v2 case {kind}/{id}"
            );
            verify_three_way(php, reg, axlic_validator, kind, id, &row[1], &row[2])?;
            total += 1;
        }
    }
    Ok(total)
}

fn verify_three_way(
    php: &mut AdapterProcess,
    reg: &SpecRegistry,
    axlic_validator: &Validator,
    kind: &str,
    id: &str,
    input: &Json,
    golden: &Json,
) -> Result<()> {
    let php_raw = php.call(kind, input)?;
    let rust = evaluate_builtin(reg, axlic_validator, kind, input)?;
    let rust_raw = canonicalize_jcs_value(&rust)?;

    // Golden values in v2 RoundingMode can exceed I-JSON safe range (e.g. 4503599627370497 fits!).
    let golden_raw = canonicalize_jcs_value(golden)?;
    let golden_sha = jcs_sha256_hex(golden)?;
    let rust_sha = jcs_sha256_hex(&rust)?;
    ensure!(
        php_raw == golden_raw && rust_raw == golden_raw && rust_sha == golden_sha,
        "{kind} {id}: PHP={php_raw} Golden={golden_raw} Rust={rust_raw}"
    );
    Ok(())
}
