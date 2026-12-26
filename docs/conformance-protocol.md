# Conformance Protocol

## NDJSON Wire Protocol

Both PHP (`Paritone\Core\Adapter\NdjsonServer`) and Rust (`paritone_core::adapter::run_stdio_adapter`) adapters speak line-delimited JSON over `stdin`/`stdout`:

- **Request line:** `[operation_name, payload]` (canonical JSON array of length 2).
- **Success response line:** RFC 8785 JCS-canonicalized JSON value.
- **Domain error response line:** RFC 9457 ProblemDetails object canonicalized with JCS:
  ```json
  {"error_code":"INVALID_MONEY","status":422,"title":"INVALID MONEY","type":"urn:paritone:problem:INVALID_MONEY"}
  ```

Adapters run as long-lived subprocesses and exit with status `0` and no trailing output when `stdin` reaches EOF.

## CLI Commands

- `bin/paritone-conformance run --offline` — validates all contracts + runs v1 (175 cases): prints `175 cases: PHP === Golden === Rust`.
- `bin/paritone-conformance run --offline --v2` — runs v2 (680 cases): prints `680 v2 cases: PHP === Golden === Rust`.
- `bin/paritone-conformance run --offline --all` — runs v1 + v2 (855 cases total).
- `bin/paritone-conformance check-contracts` — validates all schemas, registries, C01, C02, and S03a Y3 specs & fixtures.
- `bin/paritone-conformance verify-package <path> [--pg19]` — validates any package's `paritone.json`, optional migrations manifest, generic behavior/wire suites, runs both PHP and Rust adapters asserting `PHP === Golden === Rust`, and optionally verifies live PG19 Rust === PHP fingerprint parity.
- `bin/paritone-conformance fuzz [--count N] [--seed S]` — deterministic SplitMix64 differential fuzzer comparing PHP and Rust directly.
- `bin/paritone-conformance run --pg19 [--packages csv]` — validates PG19 migrations & `ax_schema_fingerprint()` across sibling packages (default: `tariffler,billium-rust`).
- `bin/paritone-conformance init <dir> --package vendor/name --prefix pfx_` — scaffolds a minimal runnable dual-language package.
