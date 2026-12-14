#![forbid(unsafe_code)]

//! Load a trusted package's ordered SQL files before opening the migration session.
use anyhow::{Result, ensure};
use regex::Regex;
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::Path;

mod postgres;

const DRIFT: &str = "RECONCILIATION_REQUIRED";
const HISTORY: &str = "SELECT version,sha256,rendered_sha256 FROM ax_schema_migrations
 WHERE schema_namespace=$1 AND package_name=$2 AND dialect=$3 ORDER BY length(version),version";
const RECORD: &str = "INSERT INTO ax_schema_migrations
 (schema_namespace,package_name,dialect,version,sha256,rendered_sha256,owner_runtime,
 min_reader_version,min_writer_version,adoption_source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    package_name: String,
    schema_namespace: String,
    dialect: String,
    owned_prefixes: Vec<String>,
    owner_runtime: String,
    min_reader_version: String,
    min_writer_version: String,
    migrations: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    version: u64,
    file: String,
    sha256: String,
    baseline: Option<String>,
    concurrently: Option<bool>,
    #[serde(skip)]
    sql: String,
}

fn sha(sql: &str) -> String {
    hex::encode(Sha256::digest(sql))
}

pub fn validate_prefixes(prefixes: &[String], other_packages: &[String]) -> Result<()> {
    let pattern = Regex::new("^[a-z][a-z0-9_]*_$")?;
    ensure!(!prefixes.is_empty(), "INVALID_PREFIX");
    for (i, p) in prefixes.iter().enumerate() {
        ensure!(
            pattern.is_match(p) && !["pg_", "ax_", "sql_"].iter().any(|s| p.starts_with(s)),
            "INVALID_PREFIX"
        );
        for q in other_packages.iter().chain(&prefixes[..i]) {
            ensure!(!p.starts_with(q) && !q.starts_with(p), "PREFIX_COLLISION");
        }
    }
    Ok(())
}

pub struct Plan(Manifest);

impl Plan {
    /// Files are relative to the selected dialect directory. Verify templates before rendering.
    pub fn load(json: &str, directory: &Path) -> Result<Self> {
        let mut m: Manifest = serde_json::from_str(json)?;
        validate_prefixes(&m.owned_prefixes, &[])?;
        ensure!(
            m.format == "paritone-migrations.v1"
                && !m.migrations.is_empty()
                && matches!(m.dialect.as_str(), "pg19" | "sqlite3mc")
                && matches!(m.owner_runtime.as_str(), "php" | "rust" | "shared_read")
                && !m.min_reader_version.is_empty()
                && !m.min_writer_version.is_empty()
                && Regex::new("^[a-z][a-z0-9_/-]*$")?.is_match(&m.package_name)
                && Regex::new("^[a-z][a-z0-9_]{0,62}$")?.is_match(&m.schema_namespace),
            "INVALID_MANIFEST"
        );
        let file = Regex::new("^[a-zA-Z0-9_-]+[.]sql$")?;
        let concurrent = Regex::new("(?is)^CREATE (UNIQUE )?INDEX CONCURRENTLY [^;]+;?$")?;
        let hash = Regex::new("^[0-9a-f]{64}$")?;
        let mut version = 0;
        for step in &mut m.migrations {
            ensure!(
                step.version > version
                    && step.version <= 9_007_199_254_740_991
                    && file.is_match(&step.file),
                "INVALID_MANIFEST"
            );
            version = step.version;
            let source = std::fs::read_to_string(directory.join(&step.file))?;
            ensure!(
                !source.trim().is_empty() && sha(&source) == step.sha256,
                DRIFT
            );
            step.sql = source.replace("__SCHEMA__", &m.schema_namespace);
            if let Some(expected) = &step.baseline {
                ensure!(
                    m.dialect == "pg19" && step.concurrently.is_none() && hash.is_match(expected),
                    "INVALID_BASELINE"
                );
            }
            if step.concurrently == Some(true) {
                ensure!(
                    m.dialect == "pg19" && concurrent.is_match(step.sql.trim()),
                    "INVALID_CONCURRENT_INDEX"
                );
            }
        }
        Ok(Self(m))
    }

    fn pending(&self, history: Vec<(String, String, String)>) -> Result<&[Step]> {
        let steps = &self.0.migrations;
        ensure!(history.len() <= steps.len(), DRIFT);
        for (s, (v, t, r)) in steps.iter().zip(&history) {
            ensure!(
                s.version.to_string() == *v && s.sha256 == *t && sha(&s.sql) == *r,
                DRIFT
            );
        }
        Ok(&steps[history.len()..])
    }

    /// The caller opens and keys the SQLite3MC connection using its single SQLite provider.
    pub fn apply_sqlite(&self, db: &mut Connection) -> Result<usize> {
        let m = &self.0;
        ensure!(m.dialect == "sqlite3mc", "WRONG_DIALECT");
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("../../sql/ax_schema_migrations.sqlite3mc.sql"))?;
        let scope = params![m.schema_namespace, m.package_name];
        let others = tx
            .prepare("SELECT prefix FROM ax_schema_prefixes WHERE schema_namespace=?1 AND package_name<>?2")?
            .query_map(scope, |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        validate_prefixes(&m.owned_prefixes, &others)?;
        for p in &m.owned_prefixes {
            tx.execute(
                "INSERT OR IGNORE INTO ax_schema_prefixes VALUES (?1,?2,?3)",
                params![m.schema_namespace, m.package_name, p],
            )?;
        }
        let history = tx
            .prepare(HISTORY)?
            .query_map(
                params![m.schema_namespace, m.package_name, m.dialect],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let pending = self.pending(history)?;
        for step in pending {
            tx.execute_batch(&step.sql)?;
            tx.execute(
                RECORD,
                params![
                    m.schema_namespace,
                    m.package_name,
                    m.dialect,
                    step.version.to_string(),
                    step.sha256,
                    sha(&step.sql),
                    m.owner_runtime,
                    m.min_reader_version,
                    m.min_writer_version,
                    "executed"
                ],
            )?;
        }
        tx.commit()?;
        Ok(pending.len())
    }
}
