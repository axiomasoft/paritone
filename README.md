# Paritone

Layer-0 polyglot parity framework for **PHP 8.4–8.6** (zero Laravel) and **Rust Edition 2024** (`#![forbid(unsafe_code)]`).

Paritone gives dual-language packages (such as `tariffler` and future `azguard`) four shared guarantees:

1. **Frozen contracts & schemas** (`schemas/`, `spec/v1/`, `fixtures/v1/`, `fixtures/v2/`, `sql/`).
2. **Standalone Layer-0 SDKs** (`rust/core` = `paritone-core`, `php/core` = `axiomasoft/paritone-php`) with zero external repo dependencies and reusable NDJSON conformance adapters.
3. **Cross-language migrations** (`paritone-migrations.v1`) via `rust/migrate` (`axioma-paritone-migrate`, feature-gated `pg19` + `sqlite3mc`) and `php/migrate` (`axiomasoft/paritone-migrate-php`, PG19-only, zero SQLite).
4. **3-way conformance engine** (`bin/paritone-conformance`): `PHP === Golden === Rust` for v1 (175 cases), v2 (680 cases), generic dual-language package verification (`verify-package`), deterministic differential fuzzing (`fuzz`), package scaffolding (`init`), and live PG19 schema fingerprint parity (`--pg19`).

## Quickstart

```bash
composer update --no-interaction --no-progress
make conformance-all
make fuzz
make verify-blueprint
make pg19
```

## Workspace Layout

| Path | Package / Crate | Purpose |
|---|---|---|
| `schemas/` | JSON Schema Draft 2020-12 | `paritone.schema.json`, migrations, wire corpus, behavior, `.axlic`, bindings, snapshots |
| `spec/v1/` | Frozen v1 specs | Identifier registry, ISO 4217, GUC profiles, sibling auth, errors, bindings, snapshots |
| `fixtures/v1/` | Frozen v1 vectors | 175 wire/behavior vectors + C01, C02, S03a Y3 fixtures |
| `fixtures/v2/` | Extended v2 corpus | 680 `WireMoney`, `Rfc8785Jcs`, and `RoundingMode` vectors |
| `sql/` | Canonical SQL contracts | `ax_schema_migrations.{pg19,sqlite3mc}.sql`, `ax_schema_fingerprint.sql` |
| `rust/core/` | `paritone-core` | Pure Layer-0 Rust SDK (JCS, Ed25519, WireMoney, RoundingMode, ULID bridge, `.axlic`, NDJSON adapter) |
| `rust/migrate/` | `axioma-paritone-migrate` | Feature-gated PG19 & SQLite3MC migration runner (`pg19`, `sqlite3mc`, `bundled-sqlite`) |
| `rust/conformance/` | `paritone-conformance` | Modular CLI: `run`, `check-contracts`, `verify-package`, `fuzz`, `init` |
| `php/core/` | `axiomasoft/paritone-php` | Pure-PHP Layer-0 SDK (zero Laravel) including `UlidBridge`, `Problem`, `Adapter\NdjsonServer` |
| `php/migrate/` | `axiomasoft/paritone-migrate-php` | PG19-only PHP migration runner (replaces `axioma/paritone-migrate-php`) |
| `php/conformance/` | Built-in PHP adapter | `adapter.php` built on `NdjsonServer` |
| `examples/azguard-blueprint/` | Dual-language reference | Executable PHP + Rust AzGuard PDP + PG19 `azg_` schema |
| `bin/` | Launchers & gates | `paritone-conformance`, `negative-install-gate.sh` |

## Documentation

- [Architecture](docs/architecture.md)
- [Dependent repositories audit & migration](docs/dependent-repos.md)
- [Adopting AzGuard](docs/adopting-azguard.md)
- [Conformance protocol](docs/conformance-protocol.md)
- [Frozen vectors provenance](docs/frozen-vectors.md)
- [Changelog](CHANGELOG.md)
