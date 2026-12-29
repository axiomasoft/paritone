//! Prefixed ULID validation matching `spec/v1/identifier-registry.v1.json`.

use crate::error::ErrorCode;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// A validated prefixed ULID (`<prefix>_<26 Crockford Base32 chars>` with leading char `0..=7`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PrefixedUlid(String);

impl PrefixedUlid {
    /// Parse and validate a prefixed ULID (`2..=4` lowercase letters + `_` + 26-char ULID).
    pub fn parse(raw: &str) -> Result<Self, ErrorCode> {
        let Some((prefix, body)) = raw.split_once('_') else {
            return Err(ErrorCode::InvalidUlid);
        };
        if !(2..=4).contains(&prefix.len())
            || !prefix.bytes().all(|b| b.is_ascii_lowercase())
            || body.len() != 26
        {
            return Err(ErrorCode::InvalidUlid);
        }
        let mut chars = body.bytes();
        let Some(first) = chars.next() else {
            return Err(ErrorCode::InvalidUlid);
        };
        if !(b'0'..=b'7').contains(&first) {
            return Err(ErrorCode::InvalidUlid);
        }
        if !chars.all(is_crockford_upper) {
            return Err(ErrorCode::InvalidUlid);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the full prefixed identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the prefix including the trailing underscore (e.g. `"ten_"`).
    #[must_use]
    pub fn prefix(&self) -> &str {
        let idx = self.0.find('_').map_or(self.0.len(), |i| i + 1);
        &self.0[..idx]
    }
}

fn is_crockford_upper(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'H'
            | b'J'..=b'K'
            | b'M'..=b'N'
            | b'P'..=b'T'
            | b'V'..=b'Z'
    )
}

impl fmt::Display for PrefixedUlid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PrefixedUlid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}
