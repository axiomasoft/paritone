# Adopting AzGuard onto Paritone (Dual-Language PHP + Rust)

`examples/azguard-blueprint/` provides a working executable reference implementing AzGuard's core authorization semantics in both PHP and Rust.

## Recommended Split-Planes Architecture

1. **Keep Laravel/Filament integration in `azguard` PHP (PAP)**
   - Manage panels, backed-enum permissions, role classes, Filament editors, and DB writes (`owner_runtime: "php"`).
2. **Extract pure authorization semantics into a dual-language contract**
   - `paritone.json`: declare `"languages": ["php", "rust"]`, `"migrations": "migrations/manifest.json"`, `"adapters"`, and `"suites"`.
   - `spec/v1/schemas/`: define portable grant, decision, and explain JSON Schemas.
   - `spec/v1/behavior/`: capture deterministic scenarios (panel isolation, wildcards `posts.*` vs `posts.**`, bare `*` rejection, scope inheritance, expiry against explicit `clock`, `requires_grant` / `policy_only` / `granted_to_all`, policy veto, `panel_epoch` CAS conflicts).
3. **Standardize migrations on `paritone-migrations.v1`**
   - Choose a unique disjoint prefix (e.g., `azg_`).
   - Emit canonical PG19 SQL (`migrations/pg19/*.sql`) and `migrations/manifest.json` with SHA-256 hashes.
   - Rust `axioma-paritone-migrate` (with `sqlite3mc` feature if needed locally) and PHP `axiomasoft/paritone-migrate-php` will share the exact `ax_schema_fingerprint()`.
4. **Implement thin conformance adapters**
   - PHP: use `Paritone\Core\Adapter\NdjsonServer` (`php/adapter.php`).
   - Rust: use `paritone_core::adapter::run_stdio_adapter` (`rust/src/main.rs`).
5. **Gate CI with Paritone**
   ```bash
   paritone-conformance verify-package .
   paritone-conformance verify-package . --pg19
   ```
   Or bootstrap a fresh package skeleton directly with:
   ```bash
   bin/paritone-conformance init ../azguard-core --package axiomasoft/azguard-core --prefix azg_
   ```
