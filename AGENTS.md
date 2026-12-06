# OxideLift v4 Engineering Constitution

## Mission and phase lock

OxideLift v4 is a self-hosted Continuous Verified Rust Compiler. `PHASE.lock` is authoritative.

While `PHASE=1`, only build:

- `oxidelift xray`
- bounded Python-to-PyO3 and TypeScript-to-napi-rs compilation
- hermetic differential verification
- cryptographically signed refusal receipts
- continuous dual-sync CI

Do not add eBPF probes, copy-on-write database replay, C/C++ migration, REA, R2C2, or production traffic mirroring until a later phase is explicitly unlocked in `PHASE.lock`.

## Non-negotiable invariants

1. Generated Rust business logic starts with `#![forbid(unsafe_code)]`. No handwritten `unsafe` is permitted.
2. Never weaken, delete, or skip a failing parity case. Phase 1 requires 100% observed differential parity.
3. Never report a successful migration when the measured CPU reduction is below 40%.
4. Refuse targets when estimated FFI marshaling time exceeds target compute time.
5. Candidate execution must be network-isolated. A required sandbox that is unavailable is a signed refusal, not a silent downgrade.
6. Source code, samples, counterexamples, and customer data remain local. Logs and receipts must redact credentials and sensitive values.
7. Generated changes are written only after all configured gates pass. Broken candidates must never be proposed as successful output.
8. Dependencies must be pinned or tightly bounded and use commercially compatible licenses.
9. Tests must be deterministic. Security controls and acceptance thresholds require regression tests.
10. Never commit credentials, generated private signing keys, customer source, build caches, or captured production inputs.

## Required checks

Before merging:

```bash
python -m ruff check .
python -m mypy src/oxidelift
python -m pytest -q
python -m build
```

When Rust is available, also compile every generated fixture with `cargo check --locked` and reject any generated source containing `unsafe`.
