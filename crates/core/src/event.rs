//! Paritone `EventEnvelope` v1 validation (`spec/v1/event-envelope.v1.json`).

use crate::error::ErrorCode;
use crate::ulid::PrefixedUlid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical 7-field event envelope shared across PHP and Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    /// Envelope schema version (must be `1`).
    pub schema_version: u32,
    /// Event identifier (`evt_...`).
    pub event_id: String,
    /// Tenant identifier (`ten_...`).
    pub tenant_id: String,
    /// UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub occurred_at: String,
    /// Non-empty idempotency key.
    pub idempotency_key: String,
    /// 32 lowercase hex trace ID.
    pub trace_id: String,
    /// 64 lowercase hex SHA-256 of canonical JCS payload.
    pub payload_jcs_sha256: String,
}

impl EventEnvelope {
    /// Validate all invariants of `EventEnvelope` against a raw JSON value.
    pub fn validate_value(value: &Value) -> Result<Self, ErrorCode> {
        let obj = value.as_object().ok_or(ErrorCode::InvalidEvent)?;
        if obj.len() != 7 {
            return Err(ErrorCode::InvalidEvent);
        }
        let env: Self = serde_json::from_value(value.clone()).map_err(|_| ErrorCode::InvalidEvent)?;
        env.validate()?;
        Ok(env)
    }

    /// Validate all field constraints on an already-deserialized envelope.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.schema_version != 1 || self.idempotency_key.is_empty() {
            return Err(ErrorCode::InvalidEvent);
        }
        let evt = PrefixedUlid::parse(&self.event_id).map_err(|_| ErrorCode::InvalidEvent)?;
        if evt.prefix() != "evt_" {
            return Err(ErrorCode::InvalidEvent);
        }
        let ten = PrefixedUlid::parse(&self.tenant_id).map_err(|_| ErrorCode::InvalidEvent)?;
        if ten.prefix() != "ten_" {
            return Err(ErrorCode::InvalidEvent);
        }
        if !is_utc_timestamp(&self.occurred_at)
            || !is_lower_hex(&self.trace_id, 32)
            || !is_lower_hex(&self.payload_jcs_sha256, 64)
        {
            return Err(ErrorCode::InvalidEvent);
        }
        Ok(())
    }
}

pub(crate) fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_utc_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let parse2 = |start: usize| -> Option<u32> {
        std::str::from_utf8(&b[start..start + 2]).ok()?.parse().ok()
    };
    let Some(year) = std::str::from_utf8(&b[0..4])
        .ok()
        .and_then(|y| y.parse::<u32>().ok())
    else {
        return false;
    };
    let (Some(month), Some(day), Some(hour), Some(min), Some(sec)) =
        (parse2(5), parse2(8), parse2(11), parse2(14), parse2(17))
    else {
        return false;
    };
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}
