//! Strict Ed25519 signature verification rejecting small-order and non-canonical points.

use crate::error::ErrorCode;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};

// Canonical y coordinates of the small-order Curve25519 points (ignoring x sign bit).
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [0u8; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
];

// Field prime p = 2^255 - 19 in little-endian bytes.
const FIELD_PRIME_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

// Group order L in little-endian bytes.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn is_admitted_point(bytes: &[u8; 32]) -> bool {
    let mut y = *bytes;
    y[31] &= 0x7f;
    !SMALL_ORDER_Y.iter().any(|s| s == &y) && lt_le(&y, &FIELD_PRIME_LE)
}

/// Decode a strict Base64-encoded 32-byte Ed25519 verifying key, rejecting small-order keys.
pub fn decode_ed25519_verifying_key_b64(b64: &str) -> Result<VerifyingKey, ErrorCode> {
    let raw = STANDARD
        .decode(b64)
        .map_err(|_| ErrorCode::InvalidSignature)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| ErrorCode::InvalidSignature)?;
    if !is_admitted_point(&arr) {
        return Err(ErrorCode::InvalidSignature);
    }
    VerifyingKey::from_bytes(&arr).map_err(|_| ErrorCode::InvalidSignature)
}

/// Strictly verify an Ed25519 detached signature against raw 32-byte key and 64-byte signature.
/// Rejects non-canonical `y >= p`, small-order `A`/`R`, and `S >= L` (matches PHP `Ed25519::verify`).
pub fn verify_ed25519_strict(
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), ErrorCode> {
    let key_arr: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| ErrorCode::InvalidSignature)?;
    let sig_arr: [u8; 64] = signature
        .try_into()
        .map_err(|_| ErrorCode::InvalidSignature)?;
    let r_arr: [u8; 32] = sig_arr[..32]
        .try_into()
        .map_err(|_| ErrorCode::InvalidSignature)?;
    let s_arr: [u8; 32] = sig_arr[32..]
        .try_into()
        .map_err(|_| ErrorCode::InvalidSignature)?;
    if !is_admitted_point(&key_arr)
        || !is_admitted_point(&r_arr)
        || !lt_le(&s_arr, &GROUP_ORDER_LE)
    {
        return Err(ErrorCode::InvalidSignature);
    }
    let vk = VerifyingKey::from_bytes(&key_arr).map_err(|_| ErrorCode::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| ErrorCode::InvalidSignature)
}
