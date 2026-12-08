# Signed parity-readiness reports

`oxidelift.shadow.readiness` converts already-signed replay receipts and an inert signed canary plan into two local artifacts:

1. a separately signed `parity-readiness/v1` JSON report; and
2. a dependency-free static HTML view of that report.

## Trust boundary

The builder refuses to produce a report unless every replay receipt verifies against an explicit trusted-key allowlist, the canary plan verifies against its own explicit trusted-key allowlist, and the plan's `receipt_sha256` binds to one of the supplied receipts. Duplicate or malformed evidence is refused.

The output contains only run timestamps, signed-document digests, case counts, parity percentages, the canary target and proposed percentages. It does not contain replay inputs, outputs, raw payloads, row values, credentials or signing keys.

## Human gate

The report disposition is always `human-approval-required`. Its canary fields must state:

- `automatic_execution: false`
- `approval_required: true`
- `approval_recorded: false`

The module has no deployment, router, load-balancer or network client. It cannot shift traffic. The static page repeats this boundary prominently. A human must review the signed evidence and separately apply every step using an external deployment system.

The existing inert canary progression is `1% → 5% → 25% → 50% → 100%`. Any requested progression remains strictly increasing and must end at 100%.

## Verification

Consumers must call `verify_parity_readiness(document, trusted_key_ids)` before trusting either the JSON or rendered HTML. `render_static_html` performs this check itself and refuses unsigned, malformed, tampered or untrusted reports.

## Current integration status

This module is additive and is not wired into the CLI. That is deliberate until the full cross-platform CI matrix is green. It does not change Phase 1 verification, promotion, receipt or refusal behaviour.
