# Paritone conformance

Install dev dependencies with `composer --working-dir=php/core install` and
`composer --working-dir=migrate-php install`. Both root-level PHP gates run
both suites. Run `conformance/bin/paritone-conformance run --offline` with
a warm Cargo cache. The launcher links the sibling erp-sdk checkout into an
ignored path. Use `ERP_SDK_DIR` to select another checkout.

Each wire row holds a case ID, input, and literal expected result. The driver
passes only the input and operation name to PHP over NDJSON and to the Rust
adapter in the same process. Successful results and RFC 9457 failures are
compared against the golden JCS bytes. Sequence scenarios also compare
ordered events, error codes, results and final state.

## Frozen inputs

* [C2SP CCTV](https://github.com/C2SP/CCTV/blob/main/ed25519/ed25519vectors.json)
  cases use the upstream case number and hex-encoded message bytes.
  Source SHA-256 `b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9`.
* [Wycheproof](https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ed25519_test.json)
  cases use the upstream tcId. The strict profile rejects low-order points,
  including those marked acceptable upstream.
  Source SHA-256 `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`.
* [ISO 4217 List One](https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml)
  published 2026-09-17. Only codes with a defined numeric minor-unit scale
  are eligible for money. The registry includes four-decimal units.
  Source SHA-256 `33139b438657d1cee116ba737807ea71d19d6de4b90f799a09c56f0cc6a1b0ff`.
