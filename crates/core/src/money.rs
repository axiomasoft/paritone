//! Exact integer monetary representation (`WireMoney`), ISO-4217 validation, and rounding.

use crate::error::ErrorCode;
use serde::{Deserialize, Deserializer, Serialize};

const MAX_SAFE_INT: i128 = 9_007_199_254_740_991;

/// ISO-4217 active currency code (three uppercase ASCII letters).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CurrencyCode(String);

impl CurrencyCode {
    /// Parse and validate a 3-letter uppercase ASCII ISO-4217 code.
    pub fn parse(input: &str) -> Result<Self, ErrorCode> {
        if input.len() == 3 && input.bytes().all(|b| b.is_ascii_uppercase()) {
            Ok(Self(input.to_owned()))
        } else {
            Err(ErrorCode::InvalidCurrency)
        }
    }

    /// Borrow the currency code string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Exact monetary wire object: `{ "minor": "<canonical i64>", "currency": "ISO" }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireMoney {
    /// ISO-4217 active currency code.
    pub currency: CurrencyCode,
    /// Canonical base-10 string representing signed `i64` minor units (no leading `+`, `-0`, or zeros).
    pub minor: String,
}

impl WireMoney {
    /// Construct and validate a `WireMoney` value.
    pub fn new(minor: &str, currency: &str) -> Result<Self, ErrorCode> {
        let parsed: i64 = minor.parse().map_err(|_| ErrorCode::InvalidMoney)?;
        if parsed.to_string() != minor {
            return Err(ErrorCode::InvalidMoney);
        }
        let code = CurrencyCode::parse(currency)?;
        Ok(Self {
            currency: code,
            minor: minor.to_owned(),
        })
    }

    /// Parse the exact signed `i64` minor units.
    pub fn minor_i64(&self) -> Result<i64, ErrorCode> {
        self.minor.parse().map_err(|_| ErrorCode::InvalidMoney)
    }
}

impl<'de> Deserialize<'de> for WireMoney {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawWireMoney {
            minor: String,
            currency: String,
        }
        let raw = RawWireMoney::deserialize(deserializer)?;
        Self::new(&raw.minor, &raw.currency).map_err(serde::de::Error::custom)
    }
}

/// Deterministic integer rounding modes shared across PHP and Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoundingMode {
    /// Round half away from zero.
    HalfUp,
    /// Banker's rounding (half to even).
    HalfEven,
    /// Round toward negative infinity.
    Floor,
    /// Round toward positive infinity.
    Ceil,
    /// Round to multiples of 100 minor units (whole currency unit) half away from zero.
    WholeUnitHalfUp,
}

/// Divide integer `n` by positive `d` using deterministic `mode`.
pub fn div_rounded(n: i128, d: i128, mode: RoundingMode) -> Result<i128, ErrorCode> {
    if !(1..=MAX_SAFE_INT).contains(&d) || !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&n) {
        return Err(ErrorCode::InvalidRounding);
    }
    let unit: i128 = if mode == RoundingMode::WholeUnitHalfUp {
        100
    } else {
        1
    };
    let denom = d.checked_mul(unit).ok_or(ErrorCode::InvalidRounding)?;
    let q = n / denom;
    let r = n % denom;
    let twice = r.unsigned_abs().checked_mul(2).ok_or(ErrorCode::InvalidRounding)?;
    let abs_d = denom.unsigned_abs();
    let adjust = match mode {
        RoundingMode::HalfUp | RoundingMode::WholeUnitHalfUp => twice >= abs_d,
        RoundingMode::HalfEven => twice > abs_d || (twice == abs_d && q % 2 != 0),
        RoundingMode::Floor => r < 0,
        RoundingMode::Ceil => r > 0,
    };
    let delta = if adjust { r.signum() } else { 0 };
    q.checked_add(delta)
        .and_then(|v| v.checked_mul(unit))
        .ok_or(ErrorCode::InvalidRounding)
}
