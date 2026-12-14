#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use axioma_core::{
    CurrencyCode, PrefixedUlid, WireMoney, canonicalize_jcs_value, div_rounded, jcs_sha256_hex,
    scan_json_strict,
};
use axioma_licensing::{
    EnvelopeSeqOutcome as Outcome, decode_ed25519_verifying_key_b64, evaluate_envelope_seq,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn read(path: &str) -> Result<Json> {
    let bytes = std::fs::read(path).with_context(|| path.to_string())?;
    scan_json_strict(&bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn sequence(input: &Json) -> Result<Json> {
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

fn adapt(kind: &str, v: &Json) -> Result<Json> {
    let s = v.as_str().unwrap_or_default();
    let iso = || read("spec/v1/iso4217-active.json");
    let (result, code) = match kind {
        "EnvelopeSequence" => return sequence(v),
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
            read("spec/v1/tenant-guc.v1.json")?.get(s).map(|p| json!(p)),
            "INVALID_PROFILE",
        ),
        "PrefixedUlid" => {
            let registry = read("spec/v1/identifier-registry.v1.json")?;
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
                .build(&read("spec/v1/event-envelope.v1.json")?)?
                .is_valid(v);
            (valid.then(|| json!(true)), "INVALID_EVENT")
        }
        _ => anyhow::bail!("unknown primitive: {kind}"),
    };
    if let Some(result) = result {
        return Ok(result);
    }
    Ok(
        json!({"status":read("spec/v1/errors.json")?[code],"error_code":code,
        "type":format!("urn:paritone:problem:{code}"),"title":code.replace('_'," ")}),
    )
}

fn main() -> Result<()> {
    let manifest = read("paritone.json")?;
    ensure!(jsonschema::is_valid(
        &read("schemas/paritone.schema.json")?,
        &manifest
    ));
    jsonschema::validator_for(&read("schemas/migrations.manifest.v1.schema.json")?)?;
    for required in [
        "WireMoney",
        "PrefixedUlid",
        "Iso4217",
        "RoundingMode",
        "Rfc8785Jcs",
        "Ed25519",
        "TenantGuc",
        "EventEnvelope",
        "EnvelopeSequence",
    ] {
        ensure!(
            manifest["fixtures"].get(required).is_some(),
            "missing {required}"
        );
    }
    let behavior = jsonschema::validator_for(&read("schemas/behavior.schema.json")?)?;
    let mut php = Command::new("php")
        .arg("conformance/adapter.php")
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
        let file = read(&format!("fixtures/v1/{dir}/{kind}.json"))?;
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
            let rust = adapt(kind, &input)?;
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
