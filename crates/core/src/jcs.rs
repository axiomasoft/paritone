//! Strict I-JSON admission scanner and RFC 8785 (JCS) canonicalizer.

use crate::error::ErrorCode;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Validate UTF-8 JSON bytes for strict integer-only I-JSON compliance:
/// - rejects duplicate object keys at any nesting depth;
/// - rejects floating-point / exponential literals;
/// - rejects integers outside IEEE-754 safe range `[-2^53+1, 2^53-1]`.
pub fn scan_json_strict(bytes: &[u8]) -> Result<(), ErrorCode> {
    let text = std::str::from_utf8(bytes).map_err(|_| ErrorCode::InvalidJson)?;
    if text.trim().is_empty() {
        return Err(ErrorCode::InvalidJson);
    }
    let mut scanner = StrictScanner {
        bytes: text.as_bytes(),
        pos: 0,
    };
    scanner.skip_ws();
    scanner.scan_value(0)?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(ErrorCode::InvalidJson);
    }
    Ok(())
}

struct StrictScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl StrictScanner<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), ErrorCode> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(ErrorCode::InvalidJson)
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), ErrorCode> {
        if depth > 128 {
            return Err(ErrorCode::InvalidJson);
        }
        match self.peek().ok_or(ErrorCode::InvalidJson)? {
            b'{' => self.scan_object(depth + 1),
            b'[' => self.scan_array(depth + 1),
            b'"' => {
                self.scan_string()?;
                Ok(())
            }
            b't' => self.scan_literal(b"true"),
            b'f' => self.scan_literal(b"false"),
            b'n' => self.scan_literal(b"null"),
            b'-' | b'0'..=b'9' => self.scan_number(),
            _ => Err(ErrorCode::InvalidJson),
        }
    }

    fn scan_literal(&mut self, lit: &[u8]) -> Result<(), ErrorCode> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ErrorCode::InvalidJson)
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), ErrorCode> {
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = std::collections::BTreeSet::new();
        loop {
            self.skip_ws();
            let raw_key = self.scan_string()?;
            let key: String = serde_json::from_str(raw_key).map_err(|_| ErrorCode::InvalidJson)?;
            if !keys.insert(key) {
                return Err(ErrorCode::InvalidJson);
            }
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(ErrorCode::InvalidJson),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), ErrorCode> {
        self.expect(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(ErrorCode::InvalidJson),
            }
        }
    }

    fn scan_string(&mut self) -> Result<&str, ErrorCode> {
        let start = self.pos;
        self.expect(b'"')?;
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => {
                    return std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| ErrorCode::InvalidJson);
                }
                b'\\' => {
                    let esc = self.peek().ok_or(ErrorCode::InvalidJson)?;
                    self.pos += 1;
                    if esc == b'u' {
                        let hex_slice = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or(ErrorCode::InvalidJson)?;
                        if !hex_slice.iter().all(u8::is_ascii_hexdigit) {
                            return Err(ErrorCode::InvalidJson);
                        }
                        self.pos += 4;
                    } else if !matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
                    {
                        return Err(ErrorCode::InvalidJson);
                    }
                }
                0x00..=0x1F => return Err(ErrorCode::InvalidJson),
                _ => {}
            }
        }
        Err(ErrorCode::InvalidJson)
    }

    fn scan_number(&mut self) -> Result<(), ErrorCode> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ErrorCode::InvalidJson),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ErrorCode::InvalidJson);
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ErrorCode::InvalidJson)?;
        if s == "-0" {
            return Err(ErrorCode::InvalidJson);
        }
        let parsed: i64 = s.parse().map_err(|_| ErrorCode::InvalidJson)?;
        if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&parsed) {
            return Err(ErrorCode::InvalidJson);
        }
        Ok(())
    }
}

/// Canonicalize a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_jcs_value(value: &Value) -> Result<String, ErrorCode> {
    serde_json_canonicalizer::to_string(value).map_err(|_| ErrorCode::InvalidJson)
}

/// Canonicalize any `Serialize` value according to RFC 8785 (JCS).
pub fn canonicalize_jcs_string<T: Serialize>(value: &T) -> Result<String, ErrorCode> {
    serde_json_canonicalizer::to_string(value).map_err(|_| ErrorCode::InvalidJson)
}

/// Compute lowercase hex SHA-256 of the RFC 8785 canonical encoding of `value`.
pub fn jcs_sha256_hex(value: &Value) -> Result<String, ErrorCode> {
    let canonical = canonicalize_jcs_value(value)?;
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}
