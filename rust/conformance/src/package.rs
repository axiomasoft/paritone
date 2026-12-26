//! Generic dual-language package verification (`paritone-conformance verify-package`).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use paritone_core::{canonicalize_jcs_value, jcs_sha256_hex, read_strict_json};
use serde_json::{Value as Json, json};

use crate::adapter_client::AdapterProcess;
use crate::pg19;

/// Verifies any package declaring `paritone.json`: manifest, migrations, wire/behavior suites,
/// 3-way `PHP === Golden === Rust` adapter execution, and optional live PG19 parity.
pub(crate) fn verify_package(paritone_root: &Path, pkg_dir: &Path, run_pg19: bool) -> Result<()> {
    let pkg_dir = pkg_dir
        .canonicalize()
        .with_context(|| format!("resolving package directory {}", pkg_dir.display()))?;
    let pj_path = pkg_dir.join("paritone.json");
    ensure!(pj_path.is_file(), "missing {}", pj_path.display());

    let pj = read_strict_json(&pj_path)?;
    let pj_schema = read_strict_json(&paritone_root.join("schemas/paritone.schema.json"))?;
    let pj_validator = jsonschema::validator_for(&pj_schema)?;
    let errs: Vec<String> = pj_validator
        .iter_errors(&pj)
        .take(5)
        .map(|e| e.to_string())
        .collect();
    ensure!(
        errs.is_empty(),
        "paritone.json schema validation failed: {}",
        errs.join("; ")
    );

    let pkg_name = pj["package"].as_str().context("package")?;
    let mut verified_cases = 0usize;

    if pj.get("migrations").is_some() {
        let mut seen_prefixes = Vec::new();
        let validated =
            pg19::validate_package(pkg_name, &pkg_dir, paritone_root, &mut seen_prefixes)?;
        if run_pg19 {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(pg19::verify_pg19_packages(paritone_root, &[validated]))?;
        }
    } else if run_pg19 {
        bail!("package '{pkg_name}' requested --pg19 but declares no migrations");
    }

    let behavior_dir = pj
        .get("suites")
        .and_then(|s| s.get("behavior"))
        .and_then(Json::as_str)
        .map(|rel| pkg_dir.join(rel))
        .unwrap_or_else(|| pkg_dir.join("spec/v1/behavior"));
    let wire_dir = pj
        .get("suites")
        .and_then(|s| s.get("wire"))
        .and_then(Json::as_str)
        .map(|rel| pkg_dir.join(rel))
        .unwrap_or_else(|| pkg_dir.join("fixtures/v1/wire"));

    let behavior_validator =
        jsonschema::options()
            .should_validate_formats(true)
            .build(&read_strict_json(
                &paritone_root.join("schemas/behavior-generic.v1.schema.json"),
            )?)?;
    let wire_validator = jsonschema::validator_for(&read_strict_json(
        &paritone_root.join("schemas/wire-corpus.v1.schema.json"),
    )?)?;

    let mut php = spawn_adapter(&pj, "php", &pkg_dir)?;
    let mut rust = spawn_adapter(&pj, "rust", &pkg_dir)?;

    let mut counts = BTreeMap::<String, usize>::new();

    if behavior_dir.is_dir() {
        for path in sorted_json_files(&behavior_dir)? {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .context("fixture stem")?
                .to_owned();
            let doc = read_strict_json(&path)?;
            let scenarios: Vec<&Json> = match &doc {
                Json::Array(arr) => {
                    ensure!(!arr.is_empty(), "empty array in {}", path.display());
                    arr.iter().collect()
                }
                Json::Object(_) => vec![&doc],
                _ => bail!("behavior file {} must be object or array", path.display()),
            };

            for (idx, sc) in scenarios.iter().enumerate() {
                let errs: Vec<String> = behavior_validator
                    .iter_errors(sc)
                    .take(5)
                    .map(|e| e.to_string())
                    .collect();
                ensure!(
                    errs.is_empty(),
                    "behavior scenario {}[{idx}] failed schema validation: {}",
                    path.display(),
                    errs.join("; ")
                );
                let op = sc
                    .get("operation")
                    .and_then(Json::as_str)
                    .unwrap_or(stem.as_str());
                let input = json!({
                    "clock": sc["clock"],
                    "id_seed": sc["id_seed"],
                    "initialState": sc["initialState"],
                    "commands": sc["commands"],
                });
                let golden = json!({
                    "state": sc["expectedNormalizedState"],
                    "results": sc["expectedResults"],
                    "events": sc["expectedEvents"],
                    "errors": sc["expectedErrorCodes"],
                });
                verify_adapters(
                    php.as_mut(),
                    rust.as_mut(),
                    op,
                    &format!("{stem}[{idx}]"),
                    &input,
                    &golden,
                )?;
                verified_cases += 1;
            }
            counts.insert(stem, scenarios.len());
        }
    }

    if wire_dir.is_dir() {
        for path in sorted_json_files(&wire_dir)? {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .context("wire stem")?
                .to_owned();
            let doc: Json = serde_json::from_slice(&std::fs::read(&path)?)?;
            ensure!(
                wire_validator.is_valid(&doc),
                "wire corpus {} failed schema validation",
                path.display()
            );
            let rows = doc.as_array().context("wire rows")?;
            for row in rows {
                let id = row[0].as_str().context("wire case id")?;
                verify_adapters(
                    php.as_mut(),
                    rust.as_mut(),
                    &stem,
                    &format!("{stem}/{id}"),
                    &row[1],
                    &row[2],
                )?;
                verified_cases += 1;
            }
            counts.insert(stem, rows.len());
        }
    }

    if let Some(expected_map) = pj["fixtures"].as_object() {
        for (name, exp_val) in expected_map {
            let expected = exp_val.as_u64().context("fixture count")? as usize;
            let actual = counts.get(name).copied().with_context(|| {
                format!("paritone.json declares fixture '{name}' but no matching suite file found")
            })?;
            ensure!(
                actual == expected,
                "fixture '{name}' count mismatch: expected {expected}, found {actual}"
            );
        }
    }

    if let Some(proc) = php {
        proc.finish()?;
    }
    if let Some(proc) = rust {
        proc.finish()?;
    }

    println!(
        "paritone-conformance verify-package: {pkg_name} ({verified_cases} cases: PHP === Golden === Rust) OK"
    );
    Ok(())
}

fn spawn_adapter(pj: &Json, lang: &str, pkg_dir: &Path) -> Result<Option<AdapterProcess>> {
    let Some(cmd_arr) = pj
        .get("adapters")
        .and_then(|a| a.get(lang))
        .and_then(Json::as_array)
    else {
        return Ok(None);
    };
    let cmd: Vec<String> = cmd_arr
        .iter()
        .map(|v| {
            v.as_str()
                .context("adapter arg string")
                .map(ToOwned::to_owned)
        })
        .collect::<Result<_>>()?;
    AdapterProcess::spawn(lang, &cmd, pkg_dir).map(Some)
}

fn verify_adapters(
    php: Option<&mut AdapterProcess>,
    rust: Option<&mut AdapterProcess>,
    op: &str,
    label: &str,
    input: &Json,
    golden: &Json,
) -> Result<()> {
    let golden_raw = canonicalize_jcs_value(golden)?;
    let golden_sha = jcs_sha256_hex(golden)?;

    if let Some(proc) = php {
        let php_raw = proc.call(op, input)?;
        ensure!(
            php_raw == golden_raw,
            "PHP mismatch on {label}: PHP={php_raw} Golden={golden_raw}"
        );
    }
    if let Some(proc) = rust {
        let rust_raw = proc.call(op, input)?;
        ensure!(
            rust_raw == golden_raw,
            "Rust mismatch on {label}: Rust={rust_raw} Golden={golden_raw}"
        );
        let parsed: Json = serde_json::from_str(&rust_raw)?;
        ensure!(
            jcs_sha256_hex(&parsed)? == golden_sha,
            "SHA drift on {label}"
        );
    }
    Ok(())
}

fn sorted_json_files(dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}
