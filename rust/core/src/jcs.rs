//! RFC 8785 JSON Canonicalization Scheme (JCS) over `serde_json_canonicalizer =0.4.1`,
//! I-JSON (`RFC 7493`) safe integer enforcement, and pre-deserialization strict lexical scanner.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum exact IEEE-754 integer permitted by I-JSON (`2^53 - 1`).
pub const IJSON_MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// Minimum exact IEEE-754 integer permitted by I-JSON (`-(2^53 - 1)`).
pub const IJSON_MIN_SAFE_INT: i64 = -9_007_199_254_740_991;

/// Errors returned by RFC 8785 JCS canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JcsError {
    /// Integer exceeds I-JSON safe range `±(2^53 - 1)`.
    #[error("integer {0} exceeds I-JSON safe range ±{IJSON_MAX_SAFE_INT}")]
    UnsafeInteger(String),
    /// Floating-point literal or non-finite number rejected.
    #[error("floating-point literal or non-finite number rejected: {0}")]
    InvalidNumber(String),
    /// Underlying serialization or syntax error.
    #[error("JCS serialization error: {0}")]
    Serialization(String),
    /// Strict pre-deserialization scan failed.
    #[error(transparent)]
    Lexical(#[from] LexicalJsonError),
}

/// Errors produced by [`scan_json_strict`] before deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LexicalJsonError {
    /// Input bytes are not valid UTF-8.
    #[error("input is not valid UTF-8")]
    InvalidUtf8,
    /// Floating-point literal (`100.50`, `1.0`, `1e5`) rejected.
    #[error("floating-point literal `{0}` is forbidden")]
    FloatLiteralForbidden(String),
    /// Unpaired UTF-16 surrogate escape rejected.
    #[error("lone UTF-16 surrogate escape `{0}` is forbidden")]
    LoneSurrogateEscape(String),
    /// Unquoted integer outside I-JSON `±(2^53 - 1)` rejected.
    #[error("unquoted integer `{0}` exceeds I-JSON safe range ±{IJSON_MAX_SAFE_INT}")]
    UnsafeIntegerLiteral(String),
    /// Duplicate object member key rejected.
    #[error("duplicate JSON object key `{0}` is forbidden")]
    DuplicateKey(String),
    /// Malformed JSON syntax or lexical token.
    #[error("malformed JSON token: {0}")]
    MalformedToken(String),
}

fn verify_value_safe_ints(value: &Value) -> Result<(), JcsError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(IJSON_MIN_SAFE_INT..=IJSON_MAX_SAFE_INT).contains(&i) {
                    return Err(JcsError::UnsafeInteger(i.to_string()));
                }
            } else if let Some(u) = n.as_u64() {
                if u > IJSON_MAX_SAFE_INT as u64 {
                    return Err(JcsError::UnsafeInteger(u.to_string()));
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JcsError::InvalidNumber(n.to_string()));
                }
            } else {
                return Err(JcsError::UnsafeInteger(n.to_string()));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                verify_value_safe_ints(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                verify_value_safe_ints(v)?;
            }
            Ok(())
        }
    }
}

/// Canonicalizes a [`Value`] to RFC 8785 JCS UTF-8 string, enforcing I-JSON integer bounds.
pub fn canonicalize_jcs_value(value: &Value) -> Result<String, JcsError> {
    verify_value_safe_ints(value)?;
    serde_json_canonicalizer::to_string(value).map_err(|e| JcsError::Serialization(e.to_string()))
}

/// Canonicalizes a raw JSON string strictly (pre-scan + parse + JCS emit).
pub fn canonicalize_jcs_str(raw: &str) -> Result<String, JcsError> {
    scan_json_strict(raw.as_bytes())?;
    let value: Value =
        serde_json::from_str(raw).map_err(|e| JcsError::Serialization(e.to_string()))?;
    canonicalize_jcs_value(&value)
}

/// Canonicalizes any [`Serialize`] value to RFC 8785 JCS UTF-8 string.
pub fn canonicalize_jcs_string<T: Serialize + ?Sized>(value: &T) -> Result<String, JcsError> {
    let val = serde_json::to_value(value).map_err(|e| JcsError::Serialization(e.to_string()))?;
    canonicalize_jcs_value(&val)
}

/// Canonicalizes any [`Serialize`] value to RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_jcs_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, JcsError> {
    canonicalize_jcs_string(value).map(String::into_bytes)
}

/// Computes lowercase hex SHA-256 over the RFC 8785 JCS encoding of `value`.
pub fn jcs_sha256_hex<T: Serialize + ?Sized>(value: &T) -> Result<String, JcsError> {
    let bytes = canonicalize_jcs_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..4]).ok()?;
    u16::from_str_radix(s, 16).ok()
}

fn scan_string(text: &str, start: usize) -> Result<usize, LexicalJsonError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' {
            return Ok(i + 1);
        }
        if ch < 0x20 {
            return Err(LexicalJsonError::MalformedToken(
                "unescaped control character inside string".to_owned(),
            ));
        }
        if ch == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(LexicalJsonError::MalformedToken(
                    "unterminated escape sequence".to_owned(),
                ));
            }
            match bytes[i] {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                b'u' => {
                    i += 1;
                    let code = parse_hex4(&bytes[i..]).ok_or_else(|| {
                        LexicalJsonError::MalformedToken("invalid \\uXXXX escape".to_owned())
                    })?;
                    i += 4;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if i + 6 <= bytes.len()
                            && bytes[i] == b'\\'
                            && bytes[i + 1] == b'u'
                            && let Some(low) = parse_hex4(&bytes[i + 2..])
                            && (0xDC00..=0xDFFF).contains(&low)
                        {
                            i += 6;
                        } else {
                            return Err(LexicalJsonError::LoneSurrogateEscape(format!(
                                "\\u{code:04x}"
                            )));
                        }
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(LexicalJsonError::LoneSurrogateEscape(format!(
                            "\\u{code:04x}"
                        )));
                    }
                }
                other => {
                    return Err(LexicalJsonError::MalformedToken(format!(
                        "unknown escape \\{}",
                        char::from(other)
                    )));
                }
            }
        } else {
            i += 1;
        }
    }
    Err(LexicalJsonError::MalformedToken(
        "unterminated string literal".to_owned(),
    ))
}

fn scan_number(text: &str, start: usize) -> Result<usize, LexicalJsonError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        let nb = bytes[i];
        if nb.is_ascii_digit() || matches!(nb, b'.' | b'e' | b'E' | b'+' | b'-') {
            i += 1;
        } else {
            break;
        }
    }
    let tok = &text[start..i];
    if tok.contains('.') || tok.contains('e') || tok.contains('E') {
        return Err(LexicalJsonError::FloatLiteralForbidden(tok.to_owned()));
    }
    let digits = tok.strip_prefix('-').unwrap_or(tok);
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(LexicalJsonError::MalformedToken(format!(
            "invalid integer token `{tok}`"
        )));
    }
    if tok == "-0" {
        return Err(LexicalJsonError::MalformedToken(
            "negative zero `-0` is forbidden".to_owned(),
        ));
    }
    match tok.parse::<i128>() {
        Ok(v) => {
            if !(i128::from(IJSON_MIN_SAFE_INT)..=i128::from(IJSON_MAX_SAFE_INT)).contains(&v) {
                return Err(LexicalJsonError::UnsafeIntegerLiteral(tok.to_owned()));
            }
        }
        Err(_) => {
            if digits.bytes().all(|d| d.is_ascii_digit()) {
                return Err(LexicalJsonError::UnsafeIntegerLiteral(tok.to_owned()));
            }
            return Err(LexicalJsonError::MalformedToken(format!(
                "invalid number token `{tok}`"
            )));
        }
    }
    Ok(i)
}

/// Lexical pre-deserialization JSON scanner enforcing strict I-JSON rules:
/// 1. Valid UTF-8
/// 2. Zero lone UTF-16 surrogates
/// 3. Zero floating-point or exponent literals
/// 4. No leading zeros (`01`), `-0`, or `+1`
/// 5. Integers strictly within `±(2^53 - 1)`
/// 6. Zero duplicate object keys (even via Unicode escapes)
/// 7. Valid JSON nesting and exact single root value
pub fn scan_json_strict(raw: &[u8]) -> Result<(), LexicalJsonError> {
    enum Container {
        Object {
            expect_key: bool,
            keys: BTreeSet<String>,
        },
        Array,
    }

    let text = std::str::from_utf8(raw).map_err(|_| LexicalJsonError::InvalidUtf8)?;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Container> = Vec::new();
    let mut saw_token = false;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                saw_token = true;
                stack.push(Container::Object {
                    expect_key: true,
                    keys: BTreeSet::new(),
                });
                i += 1;
            }
            b'}' => {
                if !matches!(stack.pop(), Some(Container::Object { .. })) {
                    return Err(LexicalJsonError::MalformedToken(
                        "unexpected `}`".to_owned(),
                    ));
                }
                i += 1;
            }
            b'[' => {
                saw_token = true;
                stack.push(Container::Array);
                i += 1;
            }
            b']' => {
                if !matches!(stack.pop(), Some(Container::Array)) {
                    return Err(LexicalJsonError::MalformedToken(
                        "unexpected `]`".to_owned(),
                    ));
                }
                i += 1;
            }
            b':' => {
                if let Some(Container::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = false;
                }
                i += 1;
            }
            b',' => {
                if let Some(Container::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = true;
                }
                i += 1;
            }
            b'"' => {
                saw_token = true;
                let end = scan_string(text, i)?;
                if let Some(Container::Object { expect_key, keys }) = stack.last_mut()
                    && *expect_key
                {
                    let decoded_key: String = serde_json::from_str(&text[i..end])
                        .map_err(|e| LexicalJsonError::MalformedToken(e.to_string()))?;
                    if !keys.insert(decoded_key.clone()) {
                        return Err(LexicalJsonError::DuplicateKey(decoded_key));
                    }
                    *expect_key = false;
                }
                i = end;
            }
            b'-' | b'0'..=b'9' => {
                saw_token = true;
                i = scan_number(text, i)?;
            }
            b't' if text[i..].starts_with("true") => {
                saw_token = true;
                i += 4;
            }
            b'f' if text[i..].starts_with("false") => {
                saw_token = true;
                i += 5;
            }
            b'n' if text[i..].starts_with("null") => {
                saw_token = true;
                i += 4;
            }
            other => {
                return Err(LexicalJsonError::MalformedToken(format!(
                    "unexpected byte 0x{other:02x}"
                )));
            }
        }
    }

    if !saw_token || !stack.is_empty() {
        return Err(LexicalJsonError::MalformedToken(
            "empty or unclosed JSON input".to_owned(),
        ));
    }

    serde_json::from_slice::<serde::de::IgnoredAny>(raw)
        .map_err(|e| LexicalJsonError::MalformedToken(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_and_sorts_utf16_keys() {
        let out = canonicalize_jcs_str("{\"\u{e000}\":1,\"😀\":2}").unwrap();
        assert_eq!(out, "{\"😀\":2,\"\u{e000}\":1}");
        assert_eq!(
            canonicalize_jcs_str("{\"z\":{},\"a\":[]}").unwrap(),
            "{\"a\":[],\"z\":{}}"
        );
    }

    #[test]
    fn rejects_invalid_ijson_tokens() {
        for bad in [
            "",
            "{\"a\":1,\"a\":2}",
            "{\"a\":0,\"\\u0061\":1}",
            "-0.0",
            "1.0",
            "1E3",
            "9007199254740992",
            "-9007199254740992",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "[1,]",
            "{\"a\":1,}",
            "true false",
            "+1",
            "01",
            "-0",
            "'a'",
            "{a:1}",
            "NaN",
            "Infinity",
        ] {
            assert!(canonicalize_jcs_str(bad).is_err(), "accepted `{bad}`");
        }
    }
}
