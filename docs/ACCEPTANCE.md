# Phase 1 Acceptance Contract

A Phase 1 target is production-eligible only when every row passes. OxideLift does not claim semantic proof beyond observed cases.

| Gate | Required result | Failure disposition |
|---|---:|---|
| Source boundary | Typed, pure supported subset | Signed `UNSUPPORTED_SOURCE` refusal |
| FFI suitability | Estimated marshaling time lower than compute time | Signed FFI refusal from `xray`/operator review |
| Rust safety | `#![forbid(unsafe_code)]`; no handwritten `unsafe` token | Signed compiler refusal |
| Rust compile | `cargo check` succeeds | Signed compiler refusal |
| Differential parity | 100.000000% of configured cases | Signed `PARITY_BELOW_THRESHOLD` refusal with first counterexample digest |
| CPU reduction | At least 40% median worker-measured reduction in production configuration | Signed `CPU_REDUCTION_BELOW_THRESHOLD` refusal |
| Isolation | Required backend reports `network_isolated=true` | Signed `SANDBOX_UNAVAILABLE` refusal |
| Evidence | Valid Ed25519 receipt from an allowlisted trusted signer, with target, input digest, source digest, generated hashes, passing thresholds, isolated verification, and matching on-disk artifact digests | No promotion |
| Atomicity | Previous passing output survives any failed update | No promotion |

## Interpretation

The benchmark inside differential workers is an early gate, not a substitute for a representative application benchmark. Python and Node process startup is excluded because workers are persistent over all cases. Tiny functions should be refused at `xray`, even if an isolated microbenchmark appears fast.

An unisolated verification with `--sandbox auto` or `--sandbox disabled` is diagnostic-only: it may report results but cannot create a signed production verification receipt. Receipt creation requires `--receipt-out` and `--signing-key` together and successful effective network isolation; `auto` may create evidence only when isolation succeeds. Configured Phase 1 sync targets accept only `sandbox = "required"`.

## Release acceptance

A tagged release also requires:

1. Python 3.11, 3.12, and 3.13 test matrix on Linux, macOS, and Windows.
2. Linux end-to-end PyO3-runner and napi-rs-runner generation.
3. Required network isolation exercised on Linux.
4. Ruff, strict mypy, package build, Clippy, and secret scan passing.
5. No unreviewed dependency or workflow permission expansion.

## Phase 2 stateful replay acceptance

The manual/PR PostgreSQL E2E uses a local PostgreSQL 16.6 service, synthetic
schema and seed fixtures, and a disposable schema/role with a strict
`oxidelift_test_` prefix. It must demonstrate ordered DB state changes, 100%
observed replay parity, effective required network isolation, value-free signed
receipt evidence, and cleanup after success, handler failure, timeout,
cancellation, and partial setup. The harness must never pass its database URL,
admin role, SQL, or test role to candidate code. Resource identifiers are
validated before cleanup SQL. Failure logs are suppressed and no test artifacts
are uploaded.

This test proves the trusted coordinator's DB-derived projection and lifecycle
boundary only. It does not claim that candidate handlers can connect to
PostgreSQL, that a production CoW provider or proxy exists, or that PostgreSQL
transaction semantics have been exhaustively verified. The regular pytest
suite skips these tests when `OXIDELIFT_TEST_DATABASE_URL` is unset.
