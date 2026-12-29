//! Zero-IO wire primitives and contract types for Paritone v1/v2.

pub mod axlic;
pub mod binding;
pub mod crypto;
pub mod error;
pub mod event;
pub mod jcs;
pub mod money;
pub mod snapshot;
pub mod ulid;

pub use axlic::{
    AxlicError, EnvelopeSeqOutcome, VerifiedAxlic, evaluate_envelope_seq, verify_axlic_v11,
};
pub use binding::{
    EpochKind, IdentifierBindingRule, ResourceBindingEpochs, TenantGucProfile,
    validate_epoch_monotonic,
};
pub use crypto::{decode_ed25519_verifying_key_b64, verify_ed25519_strict};
pub use error::{ErrorCode, ProblemDetails};
pub use event::EventEnvelope;
pub use jcs::{canonicalize_jcs_string, canonicalize_jcs_value, jcs_sha256_hex, scan_json_strict};
pub use money::{CurrencyCode, RoundingMode, WireMoney, div_rounded};
pub use snapshot::{
    SnapshotPayloadV1, SnapshotProfile, TarifflerSignedSnapshotV1, parse_signed_snapshot,
};
pub use ulid::PrefixedUlid;
