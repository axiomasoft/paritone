//! Zero-float wire money, ISO 4217 currency code, and exact `i128` rounding primitives.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// Errors returned by money, currency, or rounding operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MoneyError {
    /// Currency code is not 3 uppercase ASCII letters.
    #[error("invalid ISO 4217 currency code `{0}`")]
    InvalidCurrency(String),
    /// Wire integer string failed canonical grammar validation (`0` or `-?[1-9][0-9]*`).
    #[error("invalid canonical integer string `{0}`")]
    InvalidIntegerString(String),
    /// Rounding denominator must be strictly positive.
    #[error("denominator must be > 0, got {0}")]
    NonPositiveDenominator(i128),
    /// Checked integer overflow.
    #[error("integer overflow in rounding calculation")]
    Overflow,
}

/// 3-character uppercase ASCII ISO 4217 currency code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode([u8; 3]);

impl CurrencyCode {
    /// Parses a 3-letter uppercase ASCII ISO 4217 currency code.
    pub fn parse(raw: &str) -> Result<Self, MoneyError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_uppercase) {
            return Err(MoneyError::InvalidCurrency(raw.to_owned()));
        }
        Ok(Self([bytes[0], bytes[1], bytes[2]]))
    }

    /// Returns the 3-character ASCII string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("XXX")
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CurrencyCode {
    type Err = MoneyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for CurrencyCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

/// Validates canonical integer string grammar: exactly `0` or `-?[1-9][0-9]*`.
pub fn validate_canonical_int_string(s: &str) -> Result<(), MoneyError> {
    if s.is_empty() {
        return Err(MoneyError::InvalidIntegerString(s.to_owned()));
    }
    let bytes = s.as_bytes();
    let digits = if bytes[0] == b'-' {
        if bytes.len() == 1 || bytes[1] == b'0' {
            return Err(MoneyError::InvalidIntegerString(s.to_owned()));
        }
        &bytes[1..]
    } else {
        if bytes.len() > 1 && bytes[0] == b'0' {
            return Err(MoneyError::InvalidIntegerString(s.to_owned()));
        }
        bytes
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(MoneyError::InvalidIntegerString(s.to_owned()));
    }
    Ok(())
}

/// Currency-tagged monetary amount on JSON/JCS wire boundaries (`{"currency":"RUB","minor":"1250050"}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireMoney {
    /// ISO 4217 currency code.
    pub currency: CurrencyCode,
    /// Signed 64-bit minor units encoded as a canonical decimal string.
    #[serde(with = "decimal_i64")]
    pub minor: i64,
}

impl WireMoney {
    /// Creates a new [`WireMoney`] from exact minor units and currency.
    #[must_use]
    pub const fn new(minor: i64, currency: CurrencyCode) -> Self {
        Self { currency, minor }
    }
}

/// Serde codec for exact signed 64-bit integers carried as canonical decimal strings.
pub mod decimal_i64 {
    use super::validate_canonical_int_string;
    use serde::{Deserialize, Deserializer, Serializer, de};

    /// Serializes a signed 64-bit integer as a decimal string.
    pub fn serialize<S: Serializer>(value: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(value)
    }

    /// Rejects JSON numbers, leading zeros, `-0`, whitespace, and values outside `i64`.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        let raw = String::deserialize(d)?;
        validate_canonical_int_string(&raw).map_err(de::Error::custom)?;
        raw.parse().map_err(de::Error::custom)
    }
}

/// Explicit rounding mode for exact integer division (intentionally no `Default`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoundingMode {
    /// Half away from zero.
    HalfUp,
    /// Banker's rounding (half to nearest even).
    HalfEven,
    /// Round toward negative infinity.
    Floor,
    /// Round toward positive infinity.
    Ceil,
    /// Whole currency unit half-away-from-zero (assumes 2-decimal minor units, scale 100).
    WholeUnitHalfUp,
}

/// Divides signed `num` by strictly positive `den` using exact `i128` arithmetic.
pub fn div_rounded(num: i128, den: i128, mode: RoundingMode) -> Result<i128, MoneyError> {
    if den <= 0 {
        return Err(MoneyError::NonPositiveDenominator(den));
    }
    match mode {
        RoundingMode::WholeUnitHalfUp => {
            let unit = 100i128;
            let unit_den = den.checked_mul(unit).ok_or(MoneyError::Overflow)?;
            div_round_half(num, unit_den, false)?
                .checked_mul(unit)
                .ok_or(MoneyError::Overflow)
        }
        RoundingMode::HalfUp => div_round_half(num, den, false),
        RoundingMode::HalfEven => div_round_half(num, den, true),
        RoundingMode::Floor | RoundingMode::Ceil => {
            let (q, r) = (num / den, num % den);
            let adj = match mode {
                RoundingMode::Floor if r < 0 => -1,
                RoundingMode::Ceil if r > 0 => 1,
                _ => 0,
            };
            q.checked_add(adj).ok_or(MoneyError::Overflow)
        }
    }
}

fn div_round_half(num: i128, den: i128, tie_to_even: bool) -> Result<i128, MoneyError> {
    let (q, r) = (num / den, num % den);
    let twice = r
        .unsigned_abs()
        .checked_mul(2)
        .ok_or(MoneyError::Overflow)?;
    let abs_den = den.unsigned_abs();
    let bump = if tie_to_even {
        twice > abs_den || (twice == abs_den && q % 2 != 0)
    } else {
        twice >= abs_den
    };
    let step = match (bump, num >= 0) {
        (false, _) => 0,
        (true, true) => 1,
        (true, false) => -1,
    };
    q.checked_add(step).ok_or(MoneyError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_handles_large_i64_and_ties() {
        assert_eq!(div_rounded(5, 2, RoundingMode::HalfUp).unwrap(), 3);
        assert_eq!(div_rounded(5, 2, RoundingMode::HalfEven).unwrap(), 2);
        assert_eq!(div_rounded(-5, 2, RoundingMode::HalfUp).unwrap(), -3);
        assert_eq!(div_rounded(-5, 2, RoundingMode::HalfEven).unwrap(), -2);
        assert_eq!(
            div_rounded(9_007_199_254_740_993, 2, RoundingMode::HalfUp).unwrap(),
            4_503_599_627_370_497
        );
        assert_eq!(
            div_rounded(9_007_199_254_740_993, 2, RoundingMode::HalfEven).unwrap(),
            4_503_599_627_370_496
        );
        assert_eq!(
            div_rounded(150, 1, RoundingMode::WholeUnitHalfUp).unwrap(),
            200
        );
        assert!(div_rounded(1, 0, RoundingMode::Ceil).is_err());
    }

    #[test]
    fn wire_money_enforces_canonical_int_strings() {
        let m: WireMoney =
            serde_json::from_str(r#"{"minor":"9223372036854775807","currency":"KWD"}"#).unwrap();
        assert_eq!(m.minor, i64::MAX);
        for bad in [
            r#"{"minor":"9223372036854775808","currency":"USD"}"#,
            r#"{"minor":"-0","currency":"USD"}"#,
            r#"{"minor":"01","currency":"USD"}"#,
            r#"{"minor":"+1","currency":"USD"}"#,
            r#"{"minor":1,"currency":"USD"}"#,
            r#"{"minor":"1","currency":"USD","extra":2}"#,
        ] {
            assert!(
                serde_json::from_str::<WireMoney>(bad).is_err(),
                "accepted {bad}"
            );
        }
    }
}
