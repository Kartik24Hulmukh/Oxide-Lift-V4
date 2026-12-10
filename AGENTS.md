# OxideLift v4 Engineering Constitution

## Mission and phase lock

OxideLift v4 is a self-hosted Continuous Verified Rust Compiler. `PHASE.lock` is authoritative.

While `PHASE=2`, Phase 1 remains supported and the following Phase 2 capabilities may be built:

- passive/offline shadow-event ingestion
- OpenTelemetry and HAR replay input adapters
- local privacy-preserving structural fingerprints
- hermetic, network-isolated replay against reference and candidate handlers
- copy-on-write PostgreSQL provider interfaces and test doubles
- discrepancy clustering and synthetic reproducer evidence
- human-approved canary plans
- a Linux eBPF collector, but only behind explicit capability checks and fail-open resource guards

Phase 2 does **not** authorize C/C++ migration, REA, R2C2, binary ABI extraction, or Phase 3 CRA compiler work.

## Multi-agent coordination

Every human or automated agent must read the root-level `memory_chat.md` before planning
work or opening a pull request. Append a `CLAIM` entry before touching files and a `RESULT`,
`BLOCKED` or `HANDOFF` entry when the work lands or stalls. Entries are append-only;
correct an old entry with a new `CORRECTION` entry rather than rewriting history.

Repository-wide coordination rules:

1. At most **three implementation pull requests** may be open at once, one for each active
   engineering lane recorded in `memory_chat.md`.
2. One task has one branch and one pull request. If a pull request already exists, update it
   or hand it back to its owner. Never open a competing replacement while the earlier one
   remains open.
3. Lane file ownership in `memory_chat.md` is exclusive. Cross-lane work uses a `HANDOFF`
   entry instead of editing another lane's files.
4. A failure report names the exact job, step and error text. Guesses are labelled
   `HYPOTHESIS`; no agent presents an unconfirmed root cause as fact.
5. Issues `#121` and `#123` (hosted CoW proxy) and issue `#122` (privileged kernel attach)
   are frozen. Their open pull requests must not be merged or iterated. They may resume only
   after the founder explicitly reopens them in writing.
6. Phase 3 remains governed solely by `PHASE.lock`; revenue or roadmap prose does not unlock
   it.

## Non-negotiable invariants

1. Generated Rust business logic starts with `#![forbid(unsafe_code)]`. No handwritten `unsafe` is permitted in OxideLift business logic. A future kernel collector that requires verifier-compatible low-level code must live in a separately audited boundary, never in generated business logic.
2. Never weaken, delete, or skip a failing parity case. Verification requires 100% observed differential parity.
3. Never report a successful migration when measured CPU reduction is below 40%.
4. Refuse targets when estimated FFI marshaling time exceeds target compute time.
5. Candidate and replay execution must be network-isolated. CoW database access is allowed only through an explicit, narrowly scoped connector and never from candidate code.
6. Source code, raw payloads, samples, counterexamples, and customer data remain local. Persisted shadow evidence must be redacted or transformed into structural fingerprints.
7. Generated changes, canary plans, or promotion decisions are written only after every configured gate passes. Broken candidates never become successful output.
8. Shadow capture must be passive and fail open for the production path. Resource guards must drop shadow work before customer traffic is affected.
9. Phase 2 code must not claim `0.000ms` overhead. It records measured collector overhead and refuses production enablement above the configured budget.
10. Dependencies must be pinned or tightly bounded and use commercially compatible licences.
11. Tests must be deterministic. Security controls and acceptance thresholds require regression tests.
12. Never commit credentials, generated private signing keys, customer source, build caches, raw production captures, or database snapshots.
13. Canary execution is never automatic. OxideLift may produce a signed plan, but a human must explicitly approve traffic changes in the external deployment system.

## Required checks

Before merging:

```bash
python -m ruff check .
python -m mypy src/oxidelift
python -m pytest -q
python -m build
```

When Rust is available, compile every generated fixture with `cargo check --locked` and reject generated business logic containing `unsafe`.

For Phase 2 changes, also run deterministic shadow replay tests that prove:

- raw sensitive values do not enter persisted evidence
- replay candidate execution is network-isolated
- resource-budget overflow drops shadow work without affecting the primary path
- no canary action occurs without explicit human approval
- CoW branches are destroyed on success, failure, and cancellation
