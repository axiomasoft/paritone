#![forbid(unsafe_code)]

//! Load a trusted package's ordered SQL files before opening the migration session.
use anyhow::{Result, ensure};
use regex::Regex;
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

mod postgres;

const DRIFT: &str = "RECONCILIATION_REQUIRED";
const HISTORY: &str = "SELECT version,sha256,rendered_sha256 FROM ax_schema_migrations
 WHERE schema_namespace=$1 AND package_name=$2 AND dialect=$3 ORDER BY length(version),version";
const RECORD: &str = "INSERT INTO ax_schema_migrations
 (schema_namespace,package_name,dialect,version,sha256,rendered_sha256,owner_runtime,
 min_reader_version,min_writer_version,adoption_source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";

/// Serializable migration manifest (`paritone-migrations.v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Format identifier (`paritone-migrations.v1`).
    pub format: String,
    /// Owning package identifier.
    pub package_name: String,
    /// Target database schema namespace.
    pub schema_namespace: String,
    /// Target SQL dialect (`pg19` or `sqlite3mc`).
    pub dialect: String,
    /// Disjoint table prefixes owned by this package.
    pub owned_prefixes: Vec<String>,
    /// Runtime authorized to apply DDL (`php`, `rust`, or `shared_read`).
    pub owner_runtime: String,
    /// Minimum compatible reader version.
    pub min_reader_version: String,
    /// Minimum compatible writer version.
    pub min_writer_version: String,
    /// Ordered SQL migration steps.
    pub migrations: Vec<Step>,
}

/// Single migration step inside `manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Strictly increasing numeric migration version.
    pub version: u64,
    /// Relative SQL filename inside dialect directory.
    pub file: String,
    /// Lowercase SHA-256 hex digest of template SQL before `__SCHEMA__` substitution.
    pub sha256: String,
    /// Optional expected live PG19 fingerprint for legacy adoption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    /// Whether this step executes outside a transaction (`CREATE INDEX CONCURRENTLY`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrently: Option<bool>,
    #[serde(skip)]
    sql: String,
}

/// Summary status returned by `Plan::status_*` and `Plan::verify_*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationStatus {
    /// Package name.
    pub package_name: String,
    /// Target schema namespace.
    pub schema_namespace: String,
    /// SQL dialect.
    pub dialect: String,
    /// Owning runtime.
    pub owner_runtime: String,
    /// Number of applied steps present in `ax_schema_migrations`.
    pub applied: usize,
    /// Number of pending steps not yet applied.
    pub pending: usize,
    /// Total steps in manifest.
    pub total: usize,
    /// True when manifest matches applied history with zero drift.
    pub clean: bool,
}

/// Compute lowercase hex SHA-256 digest of SQL source text.
#[must_use]
pub fn sha256_hex(sql: &str) -> String {
    hex::encode(Sha256::digest(sql))
}

fn sha(sql: &str) -> String {
    sha256_hex(sql)
}

/// Validate that prefixes match naming rules, avoid reserved prefixes, and do not collide.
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

/// Loaded and checksum-verified Paritone migration plan.
pub struct Plan(Manifest);

impl Plan {
    /// Access the validated manifest metadata.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.0
    }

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

    /// Check applied/pending migration status on a SQLite connection without mutating schema.
    pub fn status_sqlite(&self, db: &Connection) -> Result<MigrationStatus> {
        let m = &self.0;
        ensure!(m.dialect == "sqlite3mc", "WRONG_DIALECT");
        let has_table: i64 = db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='ax_schema_migrations'",
            [],
            |r| r.get(0),
        )?;
        let history = if has_table == 0 {
            Vec::new()
        } else {
            db.prepare(HISTORY)?
                .query_map(
                    params![m.schema_namespace, m.package_name, m.dialect],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let applied = history.len();
        let pending = self.pending(history)?.len();
        Ok(MigrationStatus {
            package_name: m.package_name.clone(),
            schema_namespace: m.schema_namespace.clone(),
            dialect: m.dialect.clone(),
            owner_runtime: m.owner_runtime.clone(),
            applied,
            pending,
            total: m.migrations.len(),
            clean: true,
        })
    }

    /// The caller opens and keys the SQLite3MC connection using its single SQLite provider.
    pub fn apply_sqlite(&self, db: &mut Connection) -> Result<usize> {
        let m = &self.0;
        ensure!(m.dialect == "sqlite3mc", "WRONG_DIALECT");
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("../../../sql/ax_schema_migrations.sqlite3mc.sql"))?;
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

/// Recompute SHA-256 checksums for every SQL file referenced in `manifest_path`
/// and write the updated manifest back to disk if changed.
pub fn sync_manifest(manifest_path: &Path, sql_dir: &Path) -> Result<usize> {
    let raw = std::fs::read_to_string(manifest_path)?;
    let mut m: Manifest = serde_json::from_str(&raw)?;
    validate_prefixes(&m.owned_prefixes, &[])?;
    let mut updated = 0usize;
    for step in &mut m.migrations {
        let sql_path = sql_dir.join(&step.file);
        let source = std::fs::read_to_string(&sql_path)?;
        ensure!(!source.trim().is_empty(), "EMPTY_SQL_FILE: {}", step.file);
        let digest = sha(&source);
        if step.sha256 != digest {
            step.sha256 = digest;
            updated += 1;
        }
    }
    if updated > 0 {
        let mut out = serde_json::to_string_pretty(&m)?;
        out.push('\n');
        std::fs::write(manifest_path, out)?;
    }
    Ok(updated)
}
