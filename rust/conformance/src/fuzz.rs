//! Deterministic SplitMix64 differential fuzzer comparing PHP and Rust adapters directly.

use std::path::Path;

use anyhow::{Result, ensure};
use paritone_core::{SpecRegistry, canonicalize_jcs_value, read_strict_json};
use serde_json::{Value as Json, json};

use crate::adapter_client::AdapterProcess;
use crate::paths::php_adapter_path;
use crate::wire::evaluate_builtin;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }
}

/// Generates `count` deterministic cases across 6 primitives and asserts `PHP === Rust` on all.
pub(crate) fn run_fuzz(root: &Path, count: usize, seed: u64) -> Result<()> {
    let reg = SpecRegistry::load(&root.join("spec/v1"))?;
    let axlic_validator =
        jsonschema::options()
            .should_validate_formats(true)
            .build(&read_strict_json(
                &root.join("schemas/axlic.v1.1.schema.json"),
            )?)?;
    let currencies: Vec<String> = reg.iso4217.keys().cloned().collect();
    let prefixes: Vec<String> = reg.identifiers.keys().cloned().collect();
    let modes = [
        "HALF_UP",
        "HALF_EVEN",
        "FLOOR",
        "CEIL",
        "WHOLE_UNIT_HALF_UP",
        "BAD",
    ];

    let adapter_cmd = vec![
        "php".to_owned(),
        php_adapter_path(root).to_string_lossy().into_owned(),
    ];
    let mut php = AdapterProcess::spawn("php", &adapter_cmd, root)?;
    let mut rng = SplitMix64(seed);
    let mut counts = [0usize; 6];

    for i in 0..count {
        let bucket = i % 6;
        let (kind, input) = match bucket {
            0 => ("WireMoney", gen_money(&mut rng, &currencies)),
            1 => ("Rfc8785Jcs", gen_jcs(&mut rng)),
            2 => ("RoundingMode", gen_rounding(&mut rng, &modes)),
            3 => ("PrefixedUlid", gen_ulid(&mut rng, &prefixes)),
            4 => ("UlidBridge", gen_bridge(&mut rng, &prefixes)),
            _ => ("Ed25519", gen_ed25519(&mut rng)),
        };

        let rust_val = evaluate_builtin(&reg, &axlic_validator, kind, &input)?;
        let rust_raw = canonicalize_jcs_value(&rust_val)?;
        let php_raw = php.call(kind, &input)?;
        ensure!(
            php_raw == rust_raw,
            "fuzz divergence at seed={seed} iter={i} op={kind} input={input}: PHP={php_raw} Rust={rust_raw}"
        );
        counts[bucket] += 1;
    }

    php.finish()?;
    println!(
        "{count} fuzz cases (seed={seed}): PHP === Rust (money={}, jcs={}, round={}, ulid={}, bridge={}, ed25519={})",
        counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]
    );
    Ok(())
}

fn gen_money(rng: &mut SplitMix64, currencies: &[String]) -> Json {
    let pick = rng.next_u64() % 10;
    let minor = match pick {
        0 => json!("9007199254740993"),
        1 => json!("-9007199254740993"),
        2 => json!("9223372036854775807"),
        3 => json!("-9223372036854775808"),
        4 => json!("9223372036854775808"),
        5 => json!("-0"),
        6 => json!("01"),
        7 => json!(rng.next_u64() as i64),
        _ => json!((rng.next_u64() as i64).to_string()),
    };
    let currency = if rng.next_u64().is_multiple_of(13) {
        "ZZZ".to_owned()
    } else {
        rng.choose(currencies).clone()
    };
    json!({ "minor": minor, "currency": currency })
}

fn gen_jcs(rng: &mut SplitMix64) -> Json {
    let pick = rng.next_u64() % 12;
    match pick {
        0 => json!(format!(
            r#" {{ "z" : {} , "a" : [ true , null , false ] }} "#,
            (rng.next_u64() as i64) % 9_007_199_254_740_991
        )),
        1 => json!(r#"{"\ue000":1,"😀":2,"я":3,"а":4}"#),
        2 => json!(r#"{"a":1,"\u0061":2}"#),
        3 => json!("-0.0"),
        4 => json!("1.5"),
        5 => json!("1E2"),
        6 => json!("9007199254740992"),
        7 => json!(r#""\ud800""#),
        8 => json!(format!(r#""line\n{}\/end""#, rng.next_u64() % 1000)),
        9 => json!(r#"{"nested":{"b":2,"a":{}}}"#),
        10 => json!("[1,]"),
        _ => {
            let n = (rng.next_u64() as i64).clamp(-9_007_199_254_740_991, 9_007_199_254_740_991);
            json!(n.to_string())
        }
    }
}

fn gen_rounding(rng: &mut SplitMix64, modes: &[&str]) -> Json {
    let mode = *rng.choose(modes);
    let pick = rng.next_u64() % 8;
    let (n, d): (i64, i64) = match pick {
        0 => (9_007_199_254_740_993, 2),
        1 => (-9_007_199_254_740_993, 4),
        2 => ((rng.next_u64() as i64) % 10_000, 0),
        3 => (9_007_199_254_740_800, 1),
        4 => (-9_007_199_254_740_800, 1),
        _ => (
            (rng.next_u64() as i64) % 1_000_000_000,
            1 + ((rng.next_u64() % 1_000) as i64),
        ),
    };
    json!([mode, n, d])
}

fn gen_ulid(rng: &mut SplitMix64, prefixes: &[String]) -> Json {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let prefix = rng.choose(prefixes);
    let mut body = String::with_capacity(26);
    let first = if rng.next_u64().is_multiple_of(11) {
        b'8'
    } else {
        CROCKFORD[(rng.next_u64() % 8) as usize]
    };
    body.push(char::from(first));
    for _ in 1..26 {
        body.push(char::from(*rng.choose(CROCKFORD)));
    }
    if rng.next_u64().is_multiple_of(17) {
        json!(format!("bad_{body}"))
    } else {
        json!(format!("{prefix}{body}"))
    }
}

fn gen_bridge(rng: &mut SplitMix64, prefixes: &[String]) -> Json {
    let prefix = rng.choose(prefixes);
    if rng.next_u64().is_multiple_of(11) {
        return json!({ "prefix": prefix, "uuid": "not-a-uuid" });
    }
    let hi = rng.next_u64();
    let lo = rng.next_u64();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi.to_be_bytes());
    bytes[8..].copy_from_slice(&lo.to_be_bytes());
    let h = hex::encode(bytes);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    );
    json!({ "prefix": prefix, "uuid": uuid })
}

fn gen_ed25519(rng: &mut SplitMix64) -> Json {
    let mut key = [0u8; 32];
    let mut sig = [0u8; 64];
    for chunk in key.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    for chunk in sig.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    if rng.next_u64().is_multiple_of(9) {
        // Low-order identity point (y = 1) must be rejected by both runtimes.
        key = [0u8; 32];
        key[0] = 1;
    }
    json!([hex::encode(key), "616263", hex::encode(sig)])
}
