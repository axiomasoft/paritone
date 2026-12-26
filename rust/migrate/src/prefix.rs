//! Validation rules for `owned_prefixes` in `paritone-migrations.v1`.

use anyhow::{Result, ensure};
use regex::Regex;

/// Validates that `prefixes` are well-formed, non-reserved, and disjoint from `other_packages`.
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
