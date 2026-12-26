//! Standalone Layer-0 polyglot primitives for Paritone (`#![forbid(unsafe_code)]`, zero DB deps).

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod adapter;
pub mod axlic;
pub mod ed25519;
pub mod event;
pub mod jcs;
pub mod money;
pub mod problem;
pub mod registry;
pub mod sequence;
pub mod ulid;

pub use adapter::{AdapterError, process_stream, run_stdio_adapter};
pub use axlic::{AxlicError, VerifiedAxlic, verify_axlic_v11};
pub use ed25519::{
    Ed25519Error, decode_verifying_key_b64, decode_verifying_key_bytes, decode_verifying_key_hex,
    verify_strict, verify_strict_b64,
};
pub use event::{is_valid_utc_timestamp, validate_event_envelope};
pub use jcs::{
    IJSON_MAX_SAFE_INT, IJSON_MIN_SAFE_INT, JcsError, LexicalJsonError, canonicalize_jcs_bytes,
    canonicalize_jcs_str, canonicalize_jcs_string, canonicalize_jcs_value, jcs_sha256_hex,
    scan_json_strict,
};
pub use money::{
    CurrencyCode, MoneyError, RoundingMode, WireMoney, decimal_i64, div_rounded,
    validate_canonical_int_string,
};
pub use problem::ProblemDetails;
pub use registry::{SpecRegistry, read_strict_json};
pub use sequence::evaluate_envelope_sequence;
pub use ulid::{
    PrefixedUlid, UlidError, is_valid_prefix_with_underscore, prefixed_ulid_to_uuid,
    uuid_to_prefixed_ulid,
};
