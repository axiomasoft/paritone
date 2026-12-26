//! Contract validators orchestrator.

use std::path::Path;

use anyhow::{Result, ensure};
use paritone_core::read_strict_json;

pub(crate) mod bindings;
pub(crate) mod registry;
pub(crate) mod resource_binding;
pub(crate) mod snapshot_profiles;

/// Validates all Paritone root schemas, registries, C01, C02, and S03a Y3 contracts.
pub(crate) fn validate_all_contracts(root: &Path) -> Result<()> {
    let manifest = read_strict_json(&root.join("paritone.json"))?;
    ensure!(
        jsonschema::is_valid(
            &read_strict_json(&root.join("schemas/paritone.schema.json"))?,
            &manifest
        ),
        "paritone.json failed schemas/paritone.schema.json validation"
    );
    jsonschema::validator_for(&read_strict_json(
        &root.join("schemas/migrations.manifest.v1.schema.json"),
    )?)?;
    jsonschema::validator_for(&read_strict_json(
        &root.join("schemas/behavior.schema.json"),
    )?)?;
    jsonschema::validator_for(&read_strict_json(
        &root.join("schemas/behavior-generic.v1.schema.json"),
    )?)?;
    jsonschema::validator_for(&read_strict_json(
        &root.join("schemas/wire-corpus.v1.schema.json"),
    )?)?;
    jsonschema::options()
        .should_validate_formats(true)
        .build(&read_strict_json(
            &root.join("schemas/axlic.v1.1.schema.json"),
        )?)?;

    let closed_bytes = std::fs::read(root.join("spec/v1/entitlement-snapshot.v1.json"))?;
    let closed_snapshot_schema = serde_json::from_slice(&closed_bytes)?;
    jsonschema::options()
        .should_validate_formats(true)
        .build(&closed_snapshot_schema)?;

    snapshot_profiles::validate_entitlement_snapshot_profiles(
        &read_strict_json(&root.join("spec/v1/entitlement-snapshot-profiles.v1.json"))?,
        &read_strict_json(&root.join("schemas/entitlement-snapshot-profiles.v1.schema.json"))?,
        &closed_snapshot_schema,
        &closed_bytes,
        &read_strict_json(&root.join("schemas/entitlement-snapshot-php-extended.v1.schema.json"))?,
        &read_strict_json(&root.join("fixtures/v1/entitlement-snapshot-y3.v1.json"))?,
    )?;

    let reg = read_strict_json(&root.join("spec/v1/identifier-registry.v1.json"))?;
    registry::validate_identifier_registry(&reg)?;
    bindings::validate_identifier_bindings(
        &read_strict_json(&root.join("spec/v1/identifier-bindings.v1.json"))?,
        &read_strict_json(&root.join("schemas/identifier-bindings.v1.schema.json"))?,
        &reg,
        &read_strict_json(&root.join("fixtures/v1/identifier-bindings.v1.json"))?,
    )?;

    let guc = read_strict_json(&root.join("spec/v1/tenant-guc.v1.json"))?;
    let sibling = read_strict_json(&root.join("spec/v1/sibling-auth.v1.json"))?;
    registry::validate_tenant_guc_spec(&guc)?;
    registry::validate_sibling_auth_spec(&sibling)?;
    resource_binding::validate_resource_binding(
        &read_strict_json(&root.join("spec/v1/resource-binding.v1.json"))?,
        &read_strict_json(&root.join("schemas/resource-binding.v1.schema.json"))?,
        &guc,
        &sibling,
        &read_strict_json(&root.join("fixtures/v1/resource-binding.v1.json"))?,
    )?;
    Ok(())
}
