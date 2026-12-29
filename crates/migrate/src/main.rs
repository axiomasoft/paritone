#![forbid(unsafe_code)]

//! `paritone-migrate` CLI: apply, status, verify, sync-manifest, and optional Atlas diff wrapper.

use anyhow::{Context, Result, bail, ensure};
use axioma_paritone_migrate::{Plan, sync_manifest};
use rusqlite::Connection;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const USAGE: &str = "\
usage:
  paritone-migrate apply --manifest <path> --sql-dir <dir> --dsn <dsn> [--force-owner]
  paritone-migrate status --manifest <path> --sql-dir <dir> --dsn <dsn>
  paritone-migrate verify --manifest <path> --sql-dir <dir> [--dsn <dsn>] [--schema <schema.json>]
  paritone-migrate sync-manifest --manifest <path> --sql-dir <dir>
  paritone-migrate diff --dir <migrations-dir> --to <schema.sql> --dev-url <url> --name <name> [--manifest <path>]";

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

fn validate_schema(manifest_path: &Path, schema_path: &Path) -> Result<()> {
    let manifest_raw = std::fs::read_to_string(manifest_path)?;
    let schema_raw = std::fs::read_to_string(schema_path)?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let schema: Value = serde_json::from_str(&schema_raw)?;
    let validator = jsonschema::validator_for(&schema)?;
    if let Err(err) = validator.validate(&manifest) {
        bail!("INVALID_MANIFEST_SCHEMA: {err}");
    }
    Ok(())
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
                serde_json::json!({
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
                    serde_json::json!({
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
                serde_json::json!({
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
                    serde_json::json!({
                        "action": "diff",
                        "dir": dir.display().to_string(),
                        "synced_manifest": manifest,
                        "updated": updated
                    })
                );
            }
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}
