# Dependent Repositories Audit & Migration Guide

Audit performed against `/home/vostrikov/projects` on 2026-12-26.

## Summary Matrix

| Repository | Coupling Type | Referenced Paths | Affected by v2 Layout? |
|---|---|---|---|
| `airesto` | Git rev pin `27d3e21`, tests, scripts, OCI | `axioma-paritone-migrate` (`Cargo.toml`), `spec/v1/identifier-registry.v1.json`, `migrate-php/src/Plan.php`, `php/core/src/*`, `sql/` | Only when bumping past `refactor/paritone-v2-architecture` (`migrate-php/` → `php/migrate/`) |
| `aifina` | Acceptance gate (`tools/acceptance/packages.rs`) | `conformance/Cargo.toml`, stdout `175 cases: PHP === Golden === Rust`, `--pg19` | Only when bumping (`conformance/Cargo.toml` → root `Cargo.toml -p paritone-conformance`) |
| `tariffler` | Symlink `.deps/paritone`, tests, scripts | `migrate-rust`, `migrate-php/src/Plan.php`, `php/core/src/Jcs.php`, `sql/`, `fixtures/v1/entitlement-snapshot-y3.v1.json` | Update `migrate-rust` → `rust/migrate`, `migrate-php` → `php/migrate` when bumping |
| `erp-sdk` | Fixture reader test | `fixtures/v1/entitlement-snapshot-y3.v1.json` | **No** (unchanged) |
| `flexcrm` | Spec drift test | `spec/v1/sibling-auth.v1.json` | **No** (unchanged) |
| `billium` | Contract-only (`paritone-migrations.v1`) | `migrations/manifest.json`, `ax_schema_migrations`, `ax_schema_fingerprint` | **No** |
| `packman` | Contract-only (`ParitoneSqlMigrationSource.php`) | `paritone-migrations.v1` format | **No** |
| `portal-kit` | Contract-only (`ParitoneMigrationRunner.php`) | `paritone-migrations.v1` format | **No** |
| `edufy`, `agelto` | Indirect (vendored `packman` / `tariffler` / `billium`) | Same as upstream packages | **No** |
| `azguard` | Upcoming dual-language adopter | None yet (see `examples/azguard-blueprint/` & `docs/adopting-azguard.md`) | Ready for adoption |

## Unchanged Paths (100% Backward Compatible)

- `spec/v1/*` (including `entitlement-snapshot.v1.json` SHA-256 `0eb66e11e99c7b15178111e62b08a3c82fd6e10040ab961b1162de19687b974b`)
- `fixtures/v1/*` and `fixtures/v2/*`
- `sql/*`
- `schemas/*` (only additive optional fields added to `schemas/paritone.schema.json`)
- `php/core/src/*` (existing classes preserved with exact namespaces and signatures)
- Crate name `axioma-paritone-migrate` (Cargo automatically discovers workspace members at `rust/migrate/`)
- Stdout contract `175 cases: PHP === Golden === Rust`

## One-Line Migration Steps When Downstream Bumps to v2

1. **`tariffler`:**
   - `rust/paritone-runner/paritone-bridge/Cargo.toml`: `path = ".deps/paritone/rust/migrate"`
   - `tests/Postgres/ParitoneMigrationAndBehaviorPostgresTest.php`: `require_once "$paritone/php/migrate/src/MigrationStep.php"; require_once "$paritone/php/migrate/src/Plan.php";`
2. **`airesto`:**
   - `crates/airesto-store-pg/tests/schema_fingerprint_parity.rs`: load `php/migrate/src/{MigrationStep,Plan}.php` (or root `vendor/autoload.php`).
   - `Cargo.toml`: git dependency resolves `axioma-paritone-migrate` automatically once rev is updated; no change to crate name.
   - `airesto-testkit/src/lib.rs` and `airesto-ci/src/main.rs` (`locate_paritone_root()`): currently climb 2 parents from `axioma-paritone-migrate`'s `Cargo.toml` (`migrate-rust/Cargo.toml` → repo root); once `airesto` bumps past this branch (`rust/migrate/Cargo.toml`), update it to climb 3 parents (or resolve the nearest ancestor containing `paritone.json` / `spec/v1/identifier-registry.v1.json`).
3. **`aifina`:**
   - `tools/acceptance/packages.rs`: invoke `cargo run --locked -p paritone-conformance -- run --offline` (or `bin/paritone-conformance`).
4. **Composer consumers:**
   - `axiomasoft/paritone-migrate-php` declares `"replace": { "axioma/paritone-migrate-php": "self.version" }` so legacy constraint names continue to resolve.
