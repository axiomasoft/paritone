#![forbid(unsafe_code)]

//! `paritone-migrate` CLI: apply, status, verify, sync-manifest, diff, and check-package gate.

use anyhow::{Context, Result, bail, ensure};
use axioma_paritone_migrate::{Plan, sync_manifest};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_MANIFEST_SCHEMA: &str =
    include_str!("../../../schemas/migrations.manifest.v1.schema.json");

const USAGE: &str = "\
usage:
  paritone-migrate apply --manifest <path> --sql-dir <dir> --dsn <dsn> [--force-owner]
  paritone-migrate status --manifest <path> --sql-dir <dir> --dsn <dsn>
  paritone-migrate verify --manifest <path> --sql-dir <dir> [--dsn <dsn>] [--schema <schema.json>]
  paritone-migrate sync-manifest --manifest <path> --sql-dir <dir>
  paritone-migrate diff --dir <migrations-dir> --to <schema.sql> --dev-url <url> --name <name> [--manifest <path>]
  paritone-migrate check-package <path> [--schema <schema.json>]";

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn load_plan(manifest_path: &Path, sql_dir: &Path) -> Result<Plan> {
    let raw = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("reading manifest {}", manifest_path.display()))?;
    Plan::load(&raw, sql_dir)
}

fn validate_schema_raw(manifest_path: &Path, schema_raw: &str) -> Result<()> {
    let manifest_raw = std::fs::read_to_string(manifest_path)?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let schema: Value = serde_json::from_str(schema_raw)?;
    let validator = jsonschema::validator_for(&schema)?;
    if let Err(err) = validator.validate(&manifest) {
        bail!("INVALID_MANIFEST_SCHEMA: {err}");
    }
    Ok(())
}

fn validate_schema(manifest_path: &Path, schema_path: &Path) -> Result<()> {
    let schema_raw = std::fs::read_to_string(schema_path)?;
    validate_schema_raw(manifest_path, &schema_raw)
}

fn dir_has_entries(dir: &Path) -> Result<bool> {
    if !dir.is_dir() {
        return Ok(false);
    }
    Ok(std::fs::read_dir(dir)?.next().is_some())
}

fn find_duplicate_php_migrations(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "vendor") {
                continue;
            }
            find_duplicate_php_migrations(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "php") {
            let text = path.to_string_lossy();
            if text.contains("/database/migrations/") {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn check_package(root: &Path, schema_raw: &str) -> Result<Value> {
    let paritone_json_path = root.join("paritone.json");
    ensure!(
        paritone_json_path.is_file(),
        "MISSING_PARITONE_JSON: {}",
        paritone_json_path.display()
    );
    let pj_raw = std::fs::read_to_string(&paritone_json_path)?;
    let pj: Value = serde_json::from_str(&pj_raw)
        .with_context(|| format!("invalid JSON in {}", paritone_json_path.display()))?;
    ensure!(pj.is_object(), "INVALID_PARITONE_JSON: expected object");

    ensure!(root.join("Cargo.toml").is_file(), "MISSING_CARGO_TOML");
    ensure!(root.join("crates").is_dir(), "MISSING_CRATES_DIR");
    ensure!(root.join("composer.json").is_file(), "MISSING_COMPOSER_JSON");
    ensure!(root.join("php").is_dir(), "MISSING_PHP_DIR");
    ensure!(
        !root.join("packages").exists(),
        "LEGACY_PACKAGES_DIR_FORBIDDEN: {}",
        root.join("packages").display()
    );
    ensure!(
        !root.join("rust").exists(),
        "LEGACY_RUST_DIR_FORBIDDEN: {}",
        root.join("rust").display()
    );
    ensure!(
        dir_has_entries(&root.join("conformance"))?,
        "MISSING_OR_EMPTY_CONFORMANCE_DIR: {}",
        root.join("conformance").display()
    );

    let allowed_php_only: Vec<PathBuf> = pj
        .get("php_only_migrations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|rel| root.join(rel))
                .collect()
        })
        .unwrap_or_default();

    let mut all_php_migrations = Vec::new();
    find_duplicate_php_migrations(&root.join("php"), &mut all_php_migrations)?;
    let mut duplicate_php = Vec::new();
    let mut php_only_count = 0usize;
    for path in all_php_migrations {
        if allowed_php_only.iter().any(|dir| path.starts_with(dir)) {
            php_only_count += 1;
        } else {
            duplicate_php.push(path);
        }
    }
    ensure!(
        duplicate_php.is_empty(),
        "DUPLICATE_PHP_MIGRATIONS_FOUND: {}",
        duplicate_php
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let manifest_path = root.join("migrations/manifest.json");
    let mut migration_summary = Value::Null;
    if manifest_path.is_file() {
        validate_schema_raw(&manifest_path, schema_raw)?;
        let manifest_raw = std::fs::read_to_string(&manifest_path)?;
        let manifest_val: Value = serde_json::from_str(&manifest_raw)?;
        let dialect = manifest_val
            .get("dialect")
            .and_then(Value::as_str)
            .unwrap_or("pg19");
        let sql_dir = if let Some(custom) = pj.get("sql_dir").and_then(Value::as_str) {
            root.join(custom)
        } else {
            root.join("migrations").join(dialect)
        };
        let plan = load_plan(&manifest_path, &sql_dir)?;
        if plan.manifest().dialect == "pg19" {
            let schema_sql = root.join("migrations/schema.sql");
            ensure!(
                schema_sql.is_file() && std::fs::metadata(&schema_sql)?.len() > 0,
                "MISSING_OR_EMPTY_SCHEMA_SQL: {}",
                schema_sql.display()
            );
        }
        migration_summary = json!({
            "package_name": plan.manifest().package_name,
            "dialect": plan.manifest().dialect,
            "owner_runtime": plan.manifest().owner_runtime,
            "steps": plan.manifest().migrations.len(),
            "owned_prefixes": plan.manifest().owned_prefixes,
        });
    }

    Ok(json!({
        "action": "check-package",
        "path": root.display().to_string(),
        "package": pj.get("package").or_else(|| pj.get("name")).and_then(Value::as_str).unwrap_or("unknown"),
        "duplicate_php_migrations": 0,
        "php_only_migrations": php_only_count,
        "migrations": migration_summary,
        "ok": true
    }))
}

fn run_atlas_diff(dir: &Path, to: &Path, dev_url: &str, name: &str) -> Result<()> {
    let dir_arg = format!("file://{}", dir.display());
    let to_arg = format!("file://{}", to.display());
    let has_local_atlas = Command::new("atlas")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());

    let status = if has_local_atlas {
        Command::new("atlas")
            .args([
                "migrate",
                "diff",
                name,
                "--dir",
                &dir_arg,
                "--to",
                &to_arg,
                "--dev-url",
                dev_url,
            ])
            .status()
            .context("running local atlas migrate diff")?
    } else {
        let mount = std::env::current_dir()?;
        Command::new("docker")
            .args([
                "run",
                "--rm",
                "--network",
                "host",
                "-v",
                &format!("{}:/work", mount.display()),
                "-w",
                "/work",
                "arigaio/atlas",
                "migrate",
                "diff",
                name,
                "--dir",
                &dir_arg,
                "--to",
                &to_arg,
                "--dev-url",
                dev_url,
            ])
            .status()
            .context("running docker arigaio/atlas migrate diff")?
    };
    ensure!(status.success(), "atlas migrate diff failed with {status}");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };

    match cmd {
        "apply" => {
            let manifest = PathBuf::from(arg_val(&args, "--manifest").context(USAGE)?);
            let sql_dir = PathBuf::from(arg_val(&args, "--sql-dir").context(USAGE)?);
            let dsn = arg_val(&args, "--dsn").context(USAGE)?;
            let force_owner = has_flag(&args, "--force-owner");
            let plan = load_plan(&manifest, &sql_dir)?;
            if plan.manifest().owner_runtime == "php" && !force_owner {
                bail!(
                    "OWNER_RUNTIME_MISMATCH: manifest '{}' is owned by php; pass --force-owner to override",
                    plan.manifest().package_name
                );
            }
            let applied = if plan.manifest().dialect == "sqlite3mc" {
                let mut db = Connection::open(&dsn)?;
                plan.apply_sqlite(&mut db)?
            } else {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(plan.apply_pg(&dsn))?
            };
            println!(
                "{}",
                json!({
                    "action": "apply",
                    "package": plan.manifest().package_name,
                    "dialect": plan.manifest().dialect,
                    "applied": applied
                })
            );
            Ok(())
        }
        "status" => {
            let manifest = PathBuf::from(arg_val(&args, "--manifest").context(USAGE)?);
            let sql_dir = PathBuf::from(arg_val(&args, "--sql-dir").context(USAGE)?);
            let dsn = arg_val(&args, "--dsn").context(USAGE)?;
            let plan = load_plan(&manifest, &sql_dir)?;
            let status = if plan.manifest().dialect == "sqlite3mc" {
                let db = Connection::open(&dsn)?;
                plan.status_sqlite(&db)?
            } else {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(plan.status_pg(&dsn))?
            };
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        "verify" => {
            let manifest = PathBuf::from(arg_val(&args, "--manifest").context(USAGE)?);
            let sql_dir = PathBuf::from(arg_val(&args, "--sql-dir").context(USAGE)?);
            if let Some(schema) = arg_val(&args, "--schema") {
                validate_schema(&manifest, Path::new(&schema))?;
            }
            let plan = load_plan(&manifest, &sql_dir)?;
            if let Some(dsn) = arg_val(&args, "--dsn") {
                let status = if plan.manifest().dialect == "sqlite3mc" {
                    let db = Connection::open(&dsn)?;
                    let s = plan.status_sqlite(&db)?;
                    ensure!(s.pending == 0, "PENDING_MIGRATIONS: {}", s.pending);
                    s
                } else {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(plan.verify_pg(&dsn))?
                };
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "{}",
                    json!({
                        "action": "verify-static",
                        "package": plan.manifest().package_name,
                        "dialect": plan.manifest().dialect,
                        "steps": plan.manifest().migrations.len(),
                        "clean": true
                    })
                );
            }
            Ok(())
        }
        "sync-manifest" => {
            let manifest = PathBuf::from(arg_val(&args, "--manifest").context(USAGE)?);
            let sql_dir = PathBuf::from(arg_val(&args, "--sql-dir").context(USAGE)?);
            let updated = sync_manifest(&manifest, &sql_dir)?;
            let _ = load_plan(&manifest, &sql_dir)?;
            println!(
                "{}",
                json!({
                    "action": "sync-manifest",
                    "manifest": manifest.display().to_string(),
                    "updated": updated
                })
            );
            Ok(())
        }
        "diff" => {
            let dir = PathBuf::from(arg_val(&args, "--dir").context(USAGE)?);
            let to = PathBuf::from(arg_val(&args, "--to").context(USAGE)?);
            let dev_url = arg_val(&args, "--dev-url").context(USAGE)?;
            let name = arg_val(&args, "--name").context(USAGE)?;
            run_atlas_diff(&dir, &to, &dev_url, &name)?;
            if let Some(manifest) = arg_val(&args, "--manifest") {
                let updated = sync_manifest(Path::new(&manifest), &dir)?;
                println!(
                    "{}",
                    json!({
                        "action": "diff",
                        "dir": dir.display().to_string(),
                        "synced_manifest": manifest,
                        "updated": updated
                    })
                );
            }
            Ok(())
        }
        "check-package" => {
            let pkg_path = PathBuf::from(args.get(1).context(USAGE)?);
            let schema_raw = if let Some(schema) = arg_val(&args, "--schema") {
                std::fs::read_to_string(schema)?
            } else {
                DEFAULT_MANIFEST_SCHEMA.to_owned()
            };
            let report = check_package(&pkg_path, &schema_raw)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_package_accepts_valid_layout_and_rejects_legacy_or_duplicate_php() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("paritone.json"), r#"{"package":"axioma/demo"}"#).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        std::fs::write(root.join("composer.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("crates")).unwrap();
        std::fs::create_dir_all(root.join("php/core/src")).unwrap();
        std::fs::create_dir_all(root.join("conformance/v1")).unwrap();
        std::fs::write(root.join("conformance/v1/ok.json"), "{}").unwrap();

        let report = check_package(root, DEFAULT_MANIFEST_SCHEMA).unwrap();
        assert_eq!(report["ok"], true);

        std::fs::create_dir_all(root.join("packages")).unwrap();
        assert!(
            check_package(root, DEFAULT_MANIFEST_SCHEMA)
                .unwrap_err()
                .to_string()
                .contains("LEGACY_PACKAGES_DIR_FORBIDDEN")
        );
        std::fs::remove_dir_all(root.join("packages")).unwrap();

        std::fs::create_dir_all(root.join("php/core/database/migrations")).unwrap();
        std::fs::write(
            root.join("php/core/database/migrations/001_bad.php"),
            "<?php",
        )
        .unwrap();
        assert!(
            check_package(root, DEFAULT_MANIFEST_SCHEMA)
                .unwrap_err()
                .to_string()
                .contains("DUPLICATE_PHP_MIGRATIONS_FOUND")
        );
    }
}
