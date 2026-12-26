//! Minimal dual-language PHP + Rust package scaffolder (`paritone-conformance init`).

use std::path::Path;

use anyhow::{Context, Result, ensure};
use axioma_paritone_migrate::validate_prefixes;
use serde_json::json;
use sha2::{Digest, Sha256};

/// Scaffolds a runnable dual-language package using Paritone conventions.
pub(crate) fn init_package(
    dir: &Path,
    package_name: &str,
    prefix: &str,
    paritone_root: &Path,
) -> Result<()> {
    validate_prefixes(&[prefix.to_owned()], &[])?;
    ensure!(
        !package_name.trim().is_empty() && package_name.contains('/'),
        "package name must be vendor/name (e.g. axiomasoft/my-pkg)"
    );

    let sql_dir = dir.join("migrations/pg19");
    let beh_dir = dir.join("spec/v1/behavior");
    let php_dir = dir.join("php");
    let rust_src = dir.join("rust/src");
    for d in [&sql_dir, &beh_dir, &php_dir, &rust_src] {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }

    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {prefix}items (\n    id TEXT PRIMARY KEY,\n    state_version BIGINT NOT NULL DEFAULT 1\n);\n"
    );
    let sql_sha = hex::encode(Sha256::digest(sql.as_bytes()));
    std::fs::write(sql_dir.join("0001_init.sql"), &sql)?;

    let manifest = json!({
        "format": "paritone-migrations.v1",
        "package_name": package_name,
        "schema_namespace": "public",
        "dialect": "pg19",
        "owned_prefixes": [prefix],
        "owner_runtime": "php",
        "min_reader_version": "0.1.0",
        "min_writer_version": "0.1.0",
        "migrations": [{
            "version": 1,
            "file": "0001_init.sql",
            "sha256": sql_sha
        }]
    });
    std::fs::write(
        dir.join("migrations/manifest.json"),
        serde_json::to_string_pretty(&manifest)? + "\n",
    )?;

    let scenario = json!({
        "operation": "smoke",
        "description": "Deterministic starter behavior scenario.",
        "clock": "2026-12-26T00:00:00Z",
        "id_seed": "smk",
        "initialState": { "count": 0 },
        "commands": [{ "op": "inc" }, { "op": "inc" }],
        "expectedResults": ["ok", "ok"],
        "expectedNormalizedState": { "count": 2 },
        "expectedEvents": [
            { "id": "smk-1", "type": "incremented" },
            { "id": "smk-2", "type": "incremented" }
        ],
        "expectedErrorCodes": []
    });
    std::fs::write(
        beh_dir.join("smoke.json"),
        serde_json::to_string_pretty(&scenario)? + "\n",
    )?;

    let paritone_core_path = paritone_root.join("rust/core").canonicalize()?;
    let paritone_php_autoload = paritone_root.join("vendor/autoload.php").canonicalize()?;

    let php_adapter = format!(
        r#"<?php

declare(strict_types=1);

use Paritone\Core\Adapter\NdjsonServer;

require '{}';

$server = (new NdjsonServer(['UNKNOWN_OP' => 422]))
    ->register('smoke', static function (mixed $v): array {{
        $count = (int) ($v['initialState']['count'] ?? 0);
        $seed = (string) ($v['id_seed'] ?? 'smk');
        $results = [];
        $events = [];
        $errors = [];
        foreach (($v['commands'] ?? []) as $cmd) {{
            if (($cmd['op'] ?? null) === 'inc') {{
                $count++;
                $results[] = 'ok';
                $events[] = ['id' => $seed . '-' . $count, 'type' => 'incremented'];
            }} else {{
                $results[] = 'reject';
                $errors[] = 'UNKNOWN_OP';
            }}
        }}

        return [
            'state' => ['count' => $count],
            'results' => $results,
            'events' => $events,
            'errors' => $errors,
        ];
    }});

$server->run();
"#,
        paritone_php_autoload.display()
    );
    std::fs::write(php_dir.join("adapter.php"), php_adapter)?;

    let crate_name = package_name
        .rsplit('/')
        .next()
        .unwrap_or("paritone-pkg")
        .replace('_', "-");
    let rust_cargo = format!(
        r#"[package]
name = "{crate_name}-adapter"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
anyhow = "1"
paritone-core = {{ path = "{}" }}
serde_json = "1"

[workspace]
"#,
        paritone_core_path.display()
    );
    std::fs::write(dir.join("rust/Cargo.toml"), rust_cargo)?;

    let rust_main = r#"#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use anyhow::Result;
use paritone_core::adapter::{AdapterError, run_stdio_adapter};
use serde_json::{Value, json};

fn handle_smoke(v: &Value) -> Result<Value, AdapterError> {
    let mut count = v["initialState"]["count"].as_i64().unwrap_or(0);
    let seed = v["id_seed"].as_str().unwrap_or("smk");
    let mut results = Vec::new();
    let mut events = Vec::new();
    let mut errors = Vec::new();

    if let Some(commands) = v["commands"].as_array() {
        for cmd in commands {
            if cmd["op"].as_str() == Some("inc") {
                count += 1;
                results.push("ok");
                events.push(json!({ "id": format!("{seed}-{count}"), "type": "incremented" }));
            } else {
                results.push("reject");
                errors.push("UNKNOWN_OP");
            }
        }
    }

    Ok(json!({
        "state": { "count": count },
        "results": results,
        "events": events,
        "errors": errors,
    }))
}

fn main() -> Result<()> {
    let statuses = BTreeMap::from([("UNKNOWN_OP".to_owned(), 422u16)]);
    run_stdio_adapter(&statuses, |op, payload| match op {
        "smoke" => handle_smoke(payload),
        _ => Err(AdapterError::code("UNKNOWN_OP")),
    })
}
"#;
    std::fs::write(rust_src.join("main.rs"), rust_main)?;

    let paritone_json = json!({
        "package": package_name,
        "version": "v1",
        "languages": ["php", "rust"],
        "migrations": "migrations/manifest.json",
        "adapters": {
            "php": ["php", "php/adapter.php"],
            "rust": ["cargo", "run", "--quiet", "--manifest-path", "rust/Cargo.toml"]
        },
        "suites": {
            "behavior": "spec/v1/behavior"
        },
        "fixtures": {
            "smoke": 1
        }
    });
    std::fs::write(
        dir.join("paritone.json"),
        serde_json::to_string_pretty(&paritone_json)? + "\n",
    )?;

    println!(
        "Scaffolded dual-language Paritone package '{package_name}' in {}",
        dir.display()
    );
    Ok(())
}
