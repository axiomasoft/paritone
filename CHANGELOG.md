# Changelog

## v0.2.0 (`refactor/paritone-v2-architecture`)

### Added
- Root Rust Cargo workspace (`Cargo.toml`, `rust-toolchain.toml` = `1.99.1`, `clippy.toml`, `rustfmt.toml`) and root Composer workspace (`composer.json`, `phpstan.neon` max + strict-rules, `phpunit.xml`, `pint.json`).
- Standalone Layer-0 crate `paritone-core` (`rust/core/`), completely eliminating the external `../erp-sdk` symlink coupling.
- Reusable NDJSON stdio adapter SDKs in both languages: `paritone_core::adapter` (Rust) and `Paritone\Core\Adapter\NdjsonServer` (PHP).
- Deterministic 128-bit UUID ↔ Prefixed ULID bijection in both Rust (`paritone_core::ulid`) and PHP (`Paritone\Core\UlidBridge`), plus RFC 9457 `Problem` / `ProblemDetails`.
- Cargo feature flags on `axioma-paritone-migrate`: `default = ["pg19", "sqlite3mc"]`, `pg19`, `sqlite3mc`, `bundled-sqlite`.
- Additive JSON schemas: `schemas/behavior-generic.v1.schema.json`, `schemas/wire-corpus.v1.schema.json`, and optional `languages`, `adapters`, `suites`, `v2_fixtures` fields in `schemas/paritone.schema.json`.
- Activated the 680-vector v2 conformance corpus (`--v2`, `--all` = 855 total 3-way cases).
- Deterministic SplitMix64 differential fuzzer (`bin/paritone-conformance fuzz --count 10000 --seed 20261226`).
- Generic dual-language package verifier (`verify-package`) and scaffolder (`init`).
- Executable dual-language AzGuard reference blueprint (`examples/azguard-blueprint/`).
- Full GitHub Actions CI (`.github/workflows/ci.yml`) with composite actions, workflow linting, Rust/PHP quality matrices, fuzzing, blueprint verification, and live PostgreSQL 19 parity.

### Changed
- Reorganized `migrate-rust/` → `rust/migrate/`, `migrate-php/` → `php/migrate/` (`axiomasoft/paritone-migrate-php` with `replace: { "axioma/paritone-migrate-php": "self.version" }`), and `conformance/` → `rust/conformance/` + `php/conformance/adapter.php` + `bin/paritone-conformance`.
- Split the 1,676-line conformance runner monolith into cohesive modules (`cli`, `paths`, `adapter_client`, `validators/*`, `wire`, `package`, `pg19`, `fuzz`, `scaffold`).
- Fixed PHP `Wire::divide` to handle full 64-bit integers (including `±9007199254740993`) without overflow or artificial safe-int caps.
- Cached `spec/v1` registries in both Rust `SpecRegistry` and PHP `Wire`.
- Preserved `spec/v1/`, `fixtures/v1/`, `fixtures/v2/`, and `sql/` byte-for-byte.
