//! EventEnvelope v1 wire validation without external datetime crates.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

/// Validates a canonical `EventEnvelope` v1 JSON object against Paritone rules.
#[must_use]
pub fn validate_event_envelope(value: &Value) -> bool {
    static EVT: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^evt_[0-7][0-9A-HJKMNP-TV-Z]{25}$").ok());
    static TEN: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^ten_[0-7][0-9A-HJKMNP-TV-Z]{25}$").ok());
    static TRACE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").ok());
    static SHA: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").ok());

    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.len() != 7 || obj.get("schema_version").and_then(Value::as_i64) != Some(1) {
        return false;
    }
    let Some(occurred_at) = obj.get("occurred_at").and_then(Value::as_str) else {
        return false;
    };
    if !is_valid_utc_timestamp(occurred_at) {
        return false;
    }
    if !obj
        .get("idempotency_key")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    let matches = |key: &str, re: &LazyLock<Option<Regex>>| {
        obj.get(key)
            .and_then(Value::as_str)
            .zip(re.as_ref())
            .is_some_and(|(s, r)| r.is_match(s))
    };
    matches("event_id", &EVT)
        && matches("tenant_id", &TEN)
        && matches("trace_id", &TRACE)
        && matches("payload_jcs_sha256", &SHA)
}

/// Validates an exact calendar RFC 3339 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn is_valid_utc_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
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
    let parse_u32 = |s: &str| s.parse::<u32>().ok();
    let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss)) = (
        parse_u32(&ts[0..4]),
        parse_u32(&ts[5..7]),
        parse_u32(&ts[8..10]),
        parse_u32(&ts[11..13]),
        parse_u32(&ts[14..16]),
        parse_u32(&ts[17..19]),
    ) else {
        return false;
    };
    if !(1..=12).contains(&m) || hh > 23 || mm > 59 || ss > 59 || d == 0 {
        return false;
    }
    let is_leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    d <= max_day
}
