# Architecture

Paritone is a **Layer-0 polyglot parity framework** for repositories shared between **PHP 8.4–8.6** and **Rust Edition 2024**.

## Design Principles

1. **Zero framework / external repo coupling**
   - `paritone-core` (`rust/core`) has zero database, HTTP, or `erp-sdk` dependencies and enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]`.
   - `axiomasoft/paritone-php` and `axiomasoft/paritone-migrate-php` declare `"conflict": { "laravel/framework": "*" }` and pass `bin/negative-install-gate.sh` with zero `illuminate/*`, `laravel/*`, or `symfony/*` dependencies.
2. **Explicit dialect boundaries**
   - PostgreSQL 19 (`pg19`) is supported identically in both PHP (`Pdo\Pgsql`) and Rust (`sqlx`).
   - Encrypted SQLite3MC (`sqlite3mc`) is executed **only** in Rust (`rusqlite`). PHP packages never touch SQLite.
   - `axioma-paritone-migrate` gates backends with Cargo features (`pg19`, `sqlite3mc`, `bundled-sqlite`) so callers never inherit unwanted native library links.
3. **Three levels of cross-language proof**
   - **Wire parity**: canonical RFC 8785 JCS bytes and RFC 9457 ProblemDetails across `PHP === Golden === Rust`.
   - **Schema parity**: single PostgreSQL function `ax_schema_fingerprint(p_schema, p_prefixes)` executed after both Rust and PHP migration runners.
   - **Behavior parity**: deterministic scenarios (`clock`, `id_seed`, `initialState`, `commands[]`) producing identical normalized state, results, events, and error codes in both languages.
4. **Canonical root contracts stay stable**
   - `schemas/`, `spec/v1/`, `fixtures/v1/`, `fixtures/v2/`, and `sql/` remain untouched at repository root so downstream consumers and frozen SHA-256 hashes never drift.
