# Frozen Vectors Provenance

All frozen inputs in `fixtures/v1/`, `fixtures/v2/`, and `spec/v1/` are kept byte-for-byte immutable.

## External Upstream Sources

- **C2SP CCTV Ed25519**: <https://github.com/C2SP/CCTV/blob/main/ed25519/ed25519vectors.json>
  - SHA-256: `b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9`
- **Wycheproof Ed25519**: <https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ed25519_test.json>
  - SHA-256: `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`
  - Strict profile rejects low-order points including upstream "acceptable" entries.
- **ISO 4217 List One** (2026-09-17): <https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml>
  - SHA-256: `33139b438657d1cee116ba737807ea71d19d6de4b90f799a09c56f0cc6a1b0ff`

## Frozen Internal Contract Hashes

- `spec/v1/entitlement-snapshot.v1.json`: `0eb66e11e99c7b15178111e62b08a3c82fd6e10040ab961b1162de19687b974b`

## Corpora Counts

- **v1 (`fixtures/v1/`, 175 cases)**: `WireMoney` (19), `PrefixedUlid` (22), `Rfc8785Jcs` (22), `Iso4217` (16), `RoundingMode` (24), `Ed25519` (28), `TenantGuc` (4), `EventEnvelope` (6), `AxlicV11` (33), `EnvelopeSequence` (1).
- **v2 (`fixtures/v2/wire/`, 680 cases)**: `WireMoney` (240), `Rfc8785Jcs` (240), `RoundingMode` (200).
