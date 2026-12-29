# Polyglot Package Standard (Variant A)

This document defines the canonical repository layout, dependency boundaries, migration contract, and validation gate for all bilingual (Rust + PHP/Laravel) platform packages in the AxiomaSoft ecosystem.

## 1. Repository Layout (Variant A)

Every polyglot package uses the same root layout:

```text
<package>/
├── paritone.json              # Package metadata (format: "paritone-package.v1")
├── Cargo.toml                 # Rust workspace (members = ["crates/*"])
├── clippy.toml                # Test-only lint overrides
├── composer.json              # PHP monorepo/workspace (path repos in php/*)
├── packman.json               # Optional Packman governance descriptor
├── spec/                      # Shared language-agnostic contracts (JSON Schema, OpenAPI, behavior vectors)
├── migrations/
│   ├── manifest.json          # Canonical migration manifest ("paritone-migrations.v1")
│   ├── schema.sql             # Declarative PG19 schema snapshot (single source of truth reference)
│   ├── pg19/                  # Ordered PostgreSQL 19 SQL migrations
│   └── sqlite/                # Optional SQLite3MC migrations
├── conformance/               # Shared cross-runtime golden vectors (PHP === Golden === Rust)
├── crates/                    # Rust crates (core, migrate/store-pg/sqlite, api, server, conformance)
└── php/                       # PHP / Laravel packages (preserving original Composer package names)
    └── laravel/               # Thin Laravel bridge / client (zero business logic, zero duplicate migrations)
```

Legacy directories `packages/` and `rust/` are disallowed after migration.

## 2. Thin Paritone & Acyclic DAG

Dependencies form a strict acyclic DAG:

```text
paritone  (wire primitives, specs, universal migrations, conformance, paritone-laravel)
    ↑
tenant    (bilingual isolation core: tenant-core, tenant-pg, tenant-sqlite, php/{core,laravel,postgres,panels})
    ↑
domain packages (erp-sdk, billium, tariffler, ...)
```

`paritone` MUST remain thin:
- Allowed: zero-IO wire primitives (`PrefixedUlid`, `WireMoney`, `Jcs`, `Ed25519`, `AxlicV11`, `EventEnvelope`, `ErrorCode`), shared `spec/v1/` contracts, `paritone-migrations.v1` runners (`crates/migrate`, `php/migrate`, `php/laravel`), conformance harness, and `check-package`.
- Forbidden: product domain logic, product tables, pool/worker orchestration, or reverse dependencies on domain packages.

## 3. Universal Migrations (`paritone-migrations.v1`)

1. **Single Source of Truth:** Canonical SQL lives under `migrations/<dialect>/` and is checksummed in `migrations/manifest.json`. For PostgreSQL 19 packages, `migrations/schema.sql` holds the synchronized declarative schema reference.
2. **No Duplicate Laravel Migrations:** `php/**/database/migrations/*.php` files are forbidden. Laravel applications register and verify package migrations through `axiomasoft/paritone-laravel` (`MigrationRegistry`, `ManifestRunner`, `paritone:{migrate,status,verify}`).
3. **`owner_runtime` Contract:**
   - `"rust"`: Rust runner (`paritone-migrate apply` or crate library) executes DDL; PHP verifies checksums only unless `--force-owner` is passed.
   - `"php"`: PHP runner owns DDL execution; Rust verifies checksums only unless `--force-owner` is passed.
   - `"shared_read"`: Both runtimes verify only.
4. **Schema Isolation:** PHP and Rust share canonical table names (e.g., `trf_*`, `billium_*`, `tnt_*`) isolated by PostgreSQL schema namespace (`search_path`) and forced RLS using `NULLIF(current_setting(..., true), '')` and `set_config(..., true)`.

## 4. Verification Gate (`paritone-migrate check-package`)

Run `paritone-migrate check-package <path>` in CI and before merging changes to any polyglot package. It verifies:

1. Valid `<path>/paritone.json`.
2. Variant A structure: `Cargo.toml` + `crates/`, `composer.json` + `php/`.
3. Absence of legacy `<path>/packages/` and `<path>/rust/` directories.
4. Non-empty `<path>/conformance/`.
5. Zero duplicate `<path>/php/**/database/migrations/*.php` files.
6. When `<path>/migrations/manifest.json` is present: JSON Schema compliance (`schemas/migrations.manifest.v1.schema.json`), valid `owned_prefixes`, monotonic versions, SHA-256 verification of every SQL file, and presence of non-empty `migrations/schema.sql` for `pg19` packages.
