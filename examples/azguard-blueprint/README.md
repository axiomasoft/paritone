# AzGuard Dual-Language Blueprint

Executable reference showing how `packages/azguard` adopts Paritone under the **Split Planes** architecture:

- **PHP PAP (`php/`)**: zero-Laravel reference implementation of the decision pipeline and grant lifecycle (`DecisionEngine.php`) exposed over `Paritone\Core\Adapter\NdjsonServer`.
- **Rust PDP (`rust/`)**: `#![forbid(unsafe_code)]` implementation using `paritone-core` (`run_stdio_adapter`).
- **Canonical PG19 Schema (`migrations/`)**: `azg_panel_state`, `azg_roles`, `azg_grants`, `azg_audit_log` under `paritone-migrations.v1` with prefix `azg_`.
- **Shared Contract & Behavior (`spec/v1/`)**:
  - `schemas/portable-decision.v1.schema.json`
  - `behavior/decision_pipeline.json` (panel isolation, `posts.*` vs `posts.**`, bare `*` rejection, scope inheritance, expiry, policy veto, `policy_only`, `granted_to_all`, fail-closed unknown panel/permission)
  - `behavior/grant_lifecycle.json` (grant, idempotent replay, `panel_epoch` CAS conflict, revoke)

## Verify

```bash
bin/paritone-conformance verify-package examples/azguard-blueprint
bin/paritone-conformance verify-package examples/azguard-blueprint --pg19
```
