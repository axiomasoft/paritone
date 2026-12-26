//! RFC 9457 Problem Details envelope matching Paritone golden wire format.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Canonical RFC 9457 Problem Details representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// Stable uppercase error code (`INVALID_MONEY`, `PRODUCT_MISMATCH`, ...).
    pub error_code: String,
    /// HTTP status code.
    pub status: u16,
    /// Problem URI (`urn:paritone:problem:{error_code}`).
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Human-readable title derived from `error_code`.
    pub title: String,
}

impl ProblemDetails {
    /// Builds a canonical problem object using the `urn:paritone:problem:` URI prefix.
    #[must_use]
    pub fn new(error_code: impl Into<String>, status: u16) -> Self {
        let code = error_code.into();
        let title = code.replace('_', " ");
        let problem_type = format!("urn:paritone:problem:{code}");
        Self {
            error_code: code,
            status,
            problem_type,
            title,
        }
    }

    /// Converts this problem into a [`serde_json::Value`].
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "error_code": self.error_code,
            "status": self.status,
            "type": self.problem_type,
            "title": self.title,
        })
    }
}
