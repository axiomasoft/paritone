//! Manifest parsing, SHA-256 verification, and template rendering for `paritone-migrations.v1`.

use std::path::Path;

use anyhow::{Result, ensure};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::prefix::validate_prefixes;

pub(crate) const DRIFT: &str = "RECONCILIATION_REQUIRED";

#[cfg(any(feature = "pg19", feature = "sqlite3mc"))]
pub(crate) const HISTORY: &str = "SELECT version,sha256,rendered_sha256 FROM ax_schema_migrations
 WHERE schema_namespace=$1 AND package_name=$2 AND dialect=$3 ORDER BY length(version),version";

#[cfg(any(feature = "pg19", feature = "sqlite3mc"))]
pub(crate) const RECORD: &str = "INSERT INTO ax_schema_migrations
 (schema_namespace,package_name,dialect,version,sha256,rendered_sha256,owner_runtime,
 min_reader_version,min_writer_version,adoption_source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub(crate) format: String,
    pub(crate) package_name: String,
    pub(crate) schema_namespace: String,
    pub(crate) dialect: String,
    pub(crate) owned_prefixes: Vec<String>,
    pub(crate) owner_runtime: String,
    pub(crate) min_reader_version: String,
    pub(crate) min_writer_version: String,
    pub(crate) migrations: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    pub(crate) version: u64,
    pub(crate) file: String,
    pub(crate) sha256: String,
    pub(crate) baseline: Option<String>,
    pub(crate) concurrently: Option<bool>,
    #[serde(skip)]
    pub(crate) sql: String,
}

pub(crate) fn sha256_hex(sql: &str) -> String {
    hex::encode(Sha256::digest(sql))
}

/// Validated, pre-rendered migration plan ready to apply to PostgreSQL 19 or SQLite3MC.
pub struct Plan(
    #[cfg_attr(not(any(feature = "pg19", feature = "sqlite3mc")), allow(dead_code))]
    pub(crate)  Manifest,
);

impl Plan {
    /// Loads and verifies a `paritone-migrations.v1` manifest and all referenced SQL files.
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
        let file_re = Regex::new("^[a-zA-Z0-9_-]+[.]sql$")?;
        let concurrent_re = Regex::new("(?is)^CREATE (UNIQUE )?INDEX CONCURRENTLY [^;]+;?$")?;
        let hash_re = Regex::new("^[0-9a-f]{64}$")?;
        let mut version = 0;
        for step in &mut m.migrations {
            ensure!(
                step.version > version
                    && step.version <= 9_007_199_254_740_991
                    && file_re.is_match(&step.file),
                "INVALID_MANIFEST"
            );
            version = step.version;
            let source = std::fs::read_to_string(directory.join(&step.file))?;
            ensure!(
                !source.trim().is_empty() && sha256_hex(&source) == step.sha256,
                DRIFT
            );
            step.sql = source.replace("__SCHEMA__", &m.schema_namespace);
            if let Some(expected) = &step.baseline {
                ensure!(
                    m.dialect == "pg19"
                        && step.concurrently.is_none()
                        && hash_re.is_match(expected),
                    "INVALID_BASELINE"
                );
            }
            if step.concurrently == Some(true) {
                ensure!(
                    m.dialect == "pg19" && concurrent_re.is_match(step.sql.trim()),
                    "INVALID_CONCURRENT_INDEX"
                );
            }
        }
        Ok(Self(m))
    }

    #[cfg(any(feature = "pg19", feature = "sqlite3mc"))]
    pub(crate) fn pending(&self, history: Vec<(String, String, String)>) -> Result<&[Step]> {
        let steps = &self.0.migrations;
        ensure!(history.len() <= steps.len(), DRIFT);
        for (s, (v, t, r)) in steps.iter().zip(&history) {
            ensure!(
                s.version.to_string() == *v && s.sha256 == *t && sha256_hex(&s.sql) == *r,
                DRIFT
            );
        }
        Ok(&steps[history.len()..])
    }
}
