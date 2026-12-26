//! In-memory cached loader for Paritone `spec/v1` registries.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::jcs::scan_json_strict;

/// Cached view over canonical `spec/v1` registry files.
#[derive(Debug, Clone)]
pub struct SpecRegistry {
    /// HTTP status mapping for canonical Paritone error codes.
    pub errors: BTreeMap<String, u16>,
    /// Active ISO 4217 currency code -> minor unit scale.
    pub iso4217: BTreeMap<String, u8>,
    /// Prefixed ULID prefix -> domain description.
    pub identifiers: BTreeMap<String, String>,
    /// Product profile -> ordered list of GUC variable names.
    pub tenant_gucs: BTreeMap<String, Vec<String>>,
}

impl SpecRegistry {
    /// Loads and caches all core registries from `spec_v1_dir`.
    pub fn load(spec_v1_dir: &Path) -> Result<Self> {
        let errors: BTreeMap<String, u16> =
            serde_json::from_value(read_strict_json(&spec_v1_dir.join("errors.json"))?)
                .context("parsing errors.json")?;
        let iso4217: BTreeMap<String, u8> =
            serde_json::from_value(read_strict_json(&spec_v1_dir.join("iso4217-active.json"))?)
                .context("parsing iso4217-active.json")?;
        let identifiers: BTreeMap<String, String> = serde_json::from_value(read_strict_json(
            &spec_v1_dir.join("identifier-registry.v1.json"),
        )?)
        .context("parsing identifier-registry.v1.json")?;
        let tenant_gucs: BTreeMap<String, Vec<String>> =
            serde_json::from_value(read_strict_json(&spec_v1_dir.join("tenant-guc.v1.json"))?)
                .context("parsing tenant-guc.v1.json")?;

        Ok(Self {
            errors,
            iso4217,
            identifiers,
            tenant_gucs,
        })
    }

    /// Returns the HTTP status for `code`, defaulting to `422` when unknown.
    #[must_use]
    pub fn error_status(&self, code: &str) -> u16 {
        self.errors.get(code).copied().unwrap_or(422)
    }

    /// Returns the minor-unit scale for an active ISO 4217 currency code.
    #[must_use]
    pub fn currency_scale(&self, code: &str) -> Option<u8> {
        self.iso4217.get(code).copied()
    }

    /// Returns the registered domain label for a prefix including trailing `_`.
    #[must_use]
    pub fn identifier_domain(&self, prefix_with_underscore: &str) -> Option<&str> {
        self.identifiers
            .get(prefix_with_underscore)
            .map(String::as_str)
    }

    /// Returns the registered GUC variable list for a tenant profile.
    #[must_use]
    pub fn guc_profile(&self, profile: &str) -> Option<&[String]> {
        self.tenant_gucs.get(profile).map(Vec::as_slice)
    }
}

/// Reads a JSON file after running strict lexical admission checks.
pub fn read_strict_json(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    scan_json_strict(&bytes).with_context(|| format!("strict JSON scan {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}
