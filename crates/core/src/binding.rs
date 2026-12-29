//! Resource binding, independent version epochs, and identifier binding types (C01/C02).

use crate::error::ErrorCode;
use serde::{Deserialize, Serialize};

/// Independent version/epoch domains — values from different domains are never comparable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpochKind {
    /// Route / assignment binding decision version (`bindingVersion`).
    BindingVersion,
    /// Database physical placement fence epoch (`placement_epoch`).
    PlacementEpoch,
    /// Monotonic storage-side writer fence epoch (`writer_epoch`).
    WriterEpoch,
    /// Authorization policy epoch (`policy_epoch`).
    PolicyEpoch,
    /// Staff/membership epoch (`staff_epoch`).
    StaffEpoch,
    /// Backup restore / recovery generation (`recoveryGeneration`).
    RecoveryGeneration,
    /// Venue operational authority epoch (`venue_authority_epoch`).
    VenueAuthorityEpoch,
}

/// Independent epochs carried by a trusted `ResourceBinding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceBindingEpochs {
    /// Router binding decision version.
    pub binding_version: u64,
    /// Physical DB placement epoch.
    pub placement_epoch: u64,
    /// Storage-side writer fencing epoch.
    pub writer_epoch: u64,
    /// Authorization policy epoch.
    pub policy_epoch: u64,
    /// Staff membership epoch.
    pub staff_epoch: Option<u64>,
    /// Recovery generation after backup restore or failover.
    pub recovery_generation: Option<u64>,
    /// Venue authority epoch (Airesto profile).
    pub venue_authority_epoch: Option<u64>,
}

/// Check that an observed epoch strictly satisfies the expected epoch (no rollback allowed).
pub fn validate_epoch_monotonic(expected: u64, observed: u64) -> Result<(), ErrorCode> {
    if observed >= expected {
        Ok(())
    } else {
        Err(ErrorCode::ReconciliationRequired)
    }
}

/// Supported PostgreSQL GUC profiles (`spec/v1/tenant-guc.v1.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TenantGucProfile {
    /// ERP SDK / Aifina (`axioma.*`).
    Axioma,
    /// Billium (`billium.*`).
    Billium,
    /// Airesto (`airesto.*`).
    Airesto,
}

impl TenantGucProfile {
    /// Canonical GUC parameter list for this profile.
    #[must_use]
    pub const fn parameters(self) -> &'static [&'static str] {
        match self {
            Self::Axioma => &[
                "axioma.tenant_id",
                "axioma.org_id",
                "axioma.actor_id",
                "axioma.active_persona",
                "axioma.visible_direction_ids",
                "axioma.read_sensitive",
                "axioma.sandbox",
                "axioma.placement_epoch",
                "axioma.authz_valid_until",
                "axioma.module_epochs",
            ],
            Self::Billium => &[
                "billium.tenant_id",
                "billium.installation_ref",
                "billium.seller_ref",
                "billium.environment",
                "billium.observation_scope",
                "billium.intent_owner_namespace",
            ],
            Self::Airesto => &["airesto.venue_id", "airesto.seller_id"],
        }
    }
}

/// Ownership and cardinality metadata for an identifier link type (`spec/v1/identifier-bindings.v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierBindingRule {
    /// Prefix including trailing underscore (e.g. `"ten_"`).
    pub prefix: String,
    /// Domain label from `identifier-registry.v1.json`.
    pub registry_domain: String,
    /// Owning service/product.
    pub owner: String,
}
