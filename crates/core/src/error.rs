//! Paritone error codes and RFC 9457-style ProblemDetails.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Closed registry of Paritone contract error codes (`spec/v1/errors.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Error)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Invalid monetary representation.
    #[error("INVALID_MONEY")]
    InvalidMoney,
    /// Invalid prefixed ULID.
    #[error("INVALID_ULID")]
    InvalidUlid,
    /// Invalid or non-strict I-JSON input.
    #[error("INVALID_JSON")]
    InvalidJson,
    /// Unknown or inactive ISO-4217 currency code.
    #[error("INVALID_CURRENCY")]
    InvalidCurrency,
    /// Invalid rounding mode or operands.
    #[error("INVALID_ROUNDING")]
    InvalidRounding,
    /// Cryptographic signature verification failed.
    #[error("INVALID_SIGNATURE")]
    InvalidSignature,
    /// Unknown tenant GUC or runtime profile.
    #[error("INVALID_PROFILE")]
    InvalidProfile,
    /// Malformed event envelope.
    #[error("INVALID_EVENT")]
    InvalidEvent,
    /// Invalid table or identifier prefix.
    #[error("INVALID_PREFIX")]
    InvalidPrefix,
    /// Invalid `.axlic` envelope structure or constraints.
    #[error("INVALID_AXLIC")]
    InvalidAxlic,
    /// Envelope `productCode` does not match expected product.
    #[error("PRODUCT_MISMATCH")]
    ProductMismatch,
    /// Prefix collides with an existing or reserved prefix.
    #[error("PREFIX_COLLISION")]
    PrefixCollision,
    /// Drift detected between manifest, history, and live schema.
    #[error("RECONCILIATION_REQUIRED")]
    ReconciliationRequired,
    /// Incoming envelope sequence is older than stored state.
    #[error("STALE_ENVELOPE_SEQ")]
    StaleEnvelopeSeq,
    /// Incoming envelope shares stored sequence with conflicting payload digest.
    #[error("ENVELOPE_CONFLICT")]
    EnvelopeConflict,
}

impl ErrorCode {
    /// Canonical string identifier matching `spec/v1/errors.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidMoney => "INVALID_MONEY",
            Self::InvalidUlid => "INVALID_ULID",
            Self::InvalidJson => "INVALID_JSON",
            Self::InvalidCurrency => "INVALID_CURRENCY",
            Self::InvalidRounding => "INVALID_ROUNDING",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::InvalidProfile => "INVALID_PROFILE",
            Self::InvalidEvent => "INVALID_EVENT",
            Self::InvalidPrefix => "INVALID_PREFIX",
            Self::InvalidAxlic => "INVALID_AXLIC",
            Self::ProductMismatch => "PRODUCT_MISMATCH",
            Self::PrefixCollision => "PREFIX_COLLISION",
            Self::ReconciliationRequired => "RECONCILIATION_REQUIRED",
            Self::StaleEnvelopeSeq => "STALE_ENVELOPE_SEQ",
            Self::EnvelopeConflict => "ENVELOPE_CONFLICT",
        }
    }

    /// HTTP status code matching `spec/v1/errors.json`.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidSignature | Self::ProductMismatch => 403,
            Self::PrefixCollision
            | Self::ReconciliationRequired
            | Self::StaleEnvelopeSeq
            | Self::EnvelopeConflict => 409,
            Self::InvalidMoney
            | Self::InvalidUlid
            | Self::InvalidJson
            | Self::InvalidCurrency
            | Self::InvalidRounding
            | Self::InvalidProfile
            | Self::InvalidEvent
            | Self::InvalidPrefix
            | Self::InvalidAxlic => 422,
        }
    }

    /// Convert to canonical `ProblemDetails`.
    #[must_use]
    pub fn to_problem(self) -> ProblemDetails {
        let code = self.as_str();
        ProblemDetails {
            error_code: code.to_owned(),
            status: self.http_status(),
            problem_type: format!("urn:paritone:problem:{code}"),
            title: code.replace('_', " "),
        }
    }
}

/// Canonical error payload used across PHP and Rust conformance checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// Canonical uppercase error code.
    pub error_code: String,
    /// HTTP status code.
    pub status: u16,
    /// Problem URN (`urn:paritone:problem:<CODE>`).
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Human-readable uppercase title.
    pub title: String,
}
