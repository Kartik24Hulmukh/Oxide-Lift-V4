## Purpose

Describe the user-visible or operational problem this change solves.

## Phase and scope

- [ ] The change is permitted by `PHASE.lock`.
- [ ] No Phase 2 or Phase 3 capability is introduced.
- [ ] Unsupported behaviour still fails closed with a signed refusal.

## Security impact

- [ ] No credentials, private signing keys, customer source, or production payloads are included.
- [ ] Generated business logic remains free of handwritten `unsafe` Rust.
- [ ] Required network isolation is not weakened.
- [ ] New or changed dependencies have commercially compatible licences.

Describe any trust-boundary, workflow-permission, dependency, or evidence-format change:

## Verification

- [ ] Ruff
- [ ] Strict mypy
- [ ] Pytest with coverage floor
- [ ] Python package build
- [ ] Generated Rust check and Clippy
- [ ] Differential parity at 100%
- [ ] CPU reduction at or above 40%
- [ ] Secret scan

## Rollback

State exactly how to revert this change without losing the previous passing generated output or historical receipts.
