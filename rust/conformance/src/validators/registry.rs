//! Validators for `identifier-registry.v1.json`, `tenant-guc.v1.json`, and `sibling-auth.v1.json`.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use axioma_paritone_migrate::validate_prefixes;
use serde_json::Value as Json;

/// Validates `spec/v1/identifier-registry.v1.json` for syntax, uniqueness, and prefix disjointness.
pub(crate) fn validate_identifier_registry(registry: &Json) -> Result<()> {
    let obj = registry
        .as_object()
        .context("identifier-registry.v1.json must be a JSON object")?;
    ensure!(
        !obj.is_empty(),
        "identifier-registry.v1.json must not be empty"
    );

    let mut prefixes = Vec::with_capacity(obj.len());
    let mut seen_lower = BTreeSet::new();
    let mut seen_domains = BTreeSet::new();

    for (prefix, domain_val) in obj {
        let Some(stem) = prefix.strip_suffix('_') else {
            bail!("INVALID_PREFIX: '{prefix}' must end with '_'");
        };
        let valid_stem = stem == "op"
            || ((3..=4).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_lowercase()));
        ensure!(
            valid_stem,
            "INVALID_PREFIX: '{prefix}' must be 3-4 lowercase ASCII letters + '_' (or 'op_')"
        );
        ensure!(
            seen_lower.insert(prefix.to_ascii_lowercase()),
            "PREFIX_COLLISION: duplicate prefix '{prefix}'"
        );
        let domain = domain_val
            .as_str()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .with_context(|| format!("invalid domain label for prefix '{prefix}'"))?;
        ensure!(
            seen_domains.insert(domain.to_owned()),
            "PREFIX_COLLISION: duplicate domain label '{domain}' for '{prefix}'"
        );
        prefixes.push(prefix.clone());
    }

    validate_prefixes(&prefixes, &[])?;
    Ok(())
}

/// Validates `spec/v1/tenant-guc.v1.json`.
pub(crate) fn validate_tenant_guc_spec(guc: &Json) -> Result<()> {
    let obj = guc
        .as_object()
        .context("tenant-guc.v1.json must be a JSON object")?;
    for required_profile in ["axioma", "billium", "airesto"] {
        ensure!(
            obj.contains_key(required_profile),
            "tenant-guc.v1.json missing product GUC profile '{required_profile}'"
        );
    }
    for (profile, vars_val) in obj {
        ensure!(
            !profile.is_empty()
                && profile
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "invalid tenant-guc profile '{profile}'"
        );
        let vars = vars_val
            .as_array()
            .with_context(|| format!("tenant-guc profile '{profile}' must be an array"))?;
        ensure!(
            !vars.is_empty(),
            "tenant-guc profile '{profile}' must not be empty"
        );
        let prefix = format!("{profile}.");
        let mut seen = BTreeSet::new();
        for item in vars {
            let s = item
                .as_str()
                .with_context(|| format!("non-string GUC in '{profile}'"))?;
            ensure!(
                s.starts_with(&prefix) && s.len() > prefix.len(),
                "GUC '{s}' in profile '{profile}' must start with '{prefix}'"
            );
            ensure!(
                seen.insert(s.to_owned()),
                "duplicate GUC '{s}' in profile '{profile}'"
            );
        }
    }
    Ok(())
}

/// Validates `spec/v1/sibling-auth.v1.json`.
pub(crate) fn validate_sibling_auth_spec(sibling: &Json) -> Result<()> {
    ensure!(
        sibling["spec"].as_str() == Some("axioma.sibling-auth.v1"),
        "sibling-auth.v1.json missing spec marker"
    );
    ensure!(
        sibling["header"]["canonical"].as_str() == Some("X-Axioma-Sibling-Token"),
        "sibling-auth.v1.json canonical header must be X-Axioma-Sibling-Token"
    );
    let aliases = sibling["header"]["transition_aliases"]
        .as_array()
        .context("sibling-auth.v1.json header.transition_aliases must be an array")?;
    ensure!(
        aliases
            .iter()
            .any(|a| a.as_str() == Some("X-Sibling-Token")),
        "sibling-auth.v1.json must document transition alias X-Sibling-Token"
    );
    Ok(())
}
