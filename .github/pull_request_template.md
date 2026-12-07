## Purpose

Describe the user-visible or operational problem this change solves.

## Phase and scope

- [ ] The change is permitted by `PHASE.lock`.
- [ ] No Phase 3 capability is introduced.
- [ ] Unsupported behaviour still fails closed with a signed refusal.
- [ ] Phase 2 production-path work is passive, bounded, and fail-open.

## Security impact

- [ ] No credentials, private signing keys, customer source, raw production payloads, or database snapshots are included.
- [ ] Generated business logic remains free of handwritten `unsafe` Rust.
- [ ] Required candidate/replay network isolation is not weakened.
- [ ] Raw shadow data remains local and persisted evidence is structurally fingerprinted or redacted.
- [ ] New or changed dependencies have commercially compatible licences.
- [ ] Canary or traffic-shift actions require explicit human approval.

Describe any trust-boundary, workflow-permission, dependency, collector, database, or evidence-format change:

## Verification

- [ ] Ruff
- [ ] Strict mypy
- [ ] Pytest with coverage floor
- [ ] Python package build
- [ ] Generated Rust check and Clippy
- [ ] Differential parity at 100%
- [ ] CPU reduction at or above 40%
- [ ] Shadow resource-overflow/drop tests
- [ ] PII persistence tests
- [ ] CoW branch cleanup tests
- [ ] Secret and supply-chain scans

## Rollback

State exactly how to revert this change without affecting the production request path, losing the previous passing generated output, or deleting historical receipts.
