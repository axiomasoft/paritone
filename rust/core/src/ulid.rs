//! Prefixed Crockford Base32 ULID parsing and deterministic 128-bit UUID <-> ULID bijection.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Errors returned by ULID parsing or UUID bijection operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UlidError {
    /// Prefix does not match `^[a-z]{3,4}_$` or `op_`.
    #[error("invalid ULID prefix `{0}`")]
    InvalidPrefix(String),
    /// Crockford Base32 body is invalid.
    #[error("invalid ULID body in `{0}`")]
    InvalidBody(String),
    /// UUID string is not canonical hyphenated 36-char format.
    #[error("invalid UUID `{0}`")]
    InvalidUuid(String),
}

/// Returns `true` when `prefix` (with trailing `_`) is a valid Paritone identifier prefix.
#[must_use]
pub fn is_valid_prefix_with_underscore(prefix: &str) -> bool {
    let Some(stem) = prefix.strip_suffix('_') else {
        return false;
    };
    stem == "op" || ((3..=4).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Validated prefixed Crockford Base32 ULID (`ten_01ARZ3NDEKTSV4RRFFQ69G5FAV`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixedUlid(String);

impl PrefixedUlid {
    /// Parses a prefixed ULID string, accepting 3-4 lowercase letter stems plus `op_`.
    pub fn parse(raw: &str) -> Result<Self, UlidError> {
        let Some(pos) = raw.find('_') else {
            return Err(UlidError::InvalidPrefix(raw.to_owned()));
        };
        let prefix = &raw[..=pos];
        let body = &raw[pos + 1..];
        if !is_valid_prefix_with_underscore(prefix) {
            return Err(UlidError::InvalidPrefix(prefix.to_owned()));
        }
        if !is_valid_body(body) {
            return Err(UlidError::InvalidBody(raw.to_owned()));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the prefix including trailing underscore (e.g. `"ten_"`).
    #[must_use]
    pub fn prefix(&self) -> &str {
        self.0.find('_').map_or("", |pos| &self.0[..=pos])
    }

    /// Returns the 26-character Crockford Base32 body.
    #[must_use]
    pub fn body(&self) -> &str {
        self.0.find('_').map_or("", |pos| &self.0[pos + 1..])
    }

    /// Returns the full wire string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrefixedUlid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PrefixedUlid {
    type Err = UlidError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn is_valid_body(body: &str) -> bool {
    let bytes = body.as_bytes();
    bytes.len() == 26
        && (b'0'..=b'7').contains(&bytes[0])
        && bytes.iter().all(|b| CROCKFORD.contains(b))
}

/// Deterministic 128-bit bijection encoding a hyphenated UUID into a prefixed Crockford Base32 ULID.
pub fn uuid_to_prefixed_ulid(
    prefix_with_underscore: &str,
    uuid: &str,
) -> Result<String, UlidError> {
    if !is_valid_prefix_with_underscore(prefix_with_underscore) {
        return Err(UlidError::InvalidPrefix(prefix_with_underscore.to_owned()));
    }
    let bytes = uuid.as_bytes();
    let valid_shape = bytes.len() == 36
        && bytes.iter().enumerate().all(|(idx, ch)| {
            if matches!(idx, 8 | 13 | 18 | 23) {
                *ch == b'-'
            } else {
                ch.is_ascii_hexdigit()
            }
        });
    if !valid_shape {
        return Err(UlidError::InvalidUuid(uuid.to_owned()));
    }
    let raw =
        hex::decode(uuid.replace('-', "")).map_err(|_| UlidError::InvalidUuid(uuid.to_owned()))?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| UlidError::InvalidUuid(uuid.to_owned()))?;
    let mut value = u128::from_be_bytes(arr);
    let mut chars = [0u8; 26];
    for ch in chars.iter_mut().rev() {
        *ch = CROCKFORD[(value & 31) as usize];
        value >>= 5;
    }
    let body = std::str::from_utf8(&chars).map_err(|_| UlidError::InvalidBody(uuid.to_owned()))?;
    Ok(format!("{prefix_with_underscore}{body}"))
}

/// Deterministic 128-bit bijection decoding a prefixed Crockford Base32 ULID back into a lowercase UUID.
pub fn prefixed_ulid_to_uuid(
    prefix_with_underscore: &str,
    ulid: &str,
) -> Result<String, UlidError> {
    if !is_valid_prefix_with_underscore(prefix_with_underscore) {
        return Err(UlidError::InvalidPrefix(prefix_with_underscore.to_owned()));
    }
    let Some(body) = ulid.strip_prefix(prefix_with_underscore) else {
        return Err(UlidError::InvalidPrefix(ulid.to_owned()));
    };
    if !is_valid_body(body) {
        return Err(UlidError::InvalidBody(ulid.to_owned()));
    }
    let mut value = 0u128;
    for ch in body.bytes() {
        let digit = CROCKFORD
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| UlidError::InvalidBody(ulid.to_owned()))? as u128;
        value = (value << 5) | digit;
    }
    let h = hex::encode(value.to_be_bytes());
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_op_prefixes() {
        let u = PrefixedUlid::parse("op_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        assert_eq!(u.prefix(), "op_");
        let r = PrefixedUlid::parse("rord_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        assert_eq!(r.prefix(), "rord_");
        assert!(PrefixedUlid::parse("ab_01ARZ3NDEKTSV4RRFFQ69G5FAV").is_err());
        assert!(PrefixedUlid::parse("ten_81ARZ3NDEKTSV4RRFFQ69G5FAV").is_err());
    }

    #[test]
    fn uuid_bridge_round_trips_exact_tariffler_vectors() {
        for (prefix, uuid, ulid) in [
            (
                "ten_",
                "00000000-0000-0000-0000-000000000000",
                "ten_00000000000000000000000000",
            ),
            (
                "ail_",
                "ffffffff-ffff-ffff-ffff-ffffffffffff",
                "ail_7ZZZZZZZZZZZZZZZZZZZZZZZZZ",
            ),
            (
                "pyr_",
                "018f0000-0000-7000-8000-00000000001f",
                "pyr_01HW000000E00800000000000Z",
            ),
        ] {
            assert_eq!(uuid_to_prefixed_ulid(prefix, uuid).unwrap(), ulid);
            assert_eq!(prefixed_ulid_to_uuid(prefix, ulid).unwrap(), uuid);
        }
        assert!(uuid_to_prefixed_ulid("pyr_", "018f000000007000800000000000001f").is_err());
    }
}
