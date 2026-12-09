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

The benchmark inside differential workers is an early gate, not a substitute for a representative application benchmark. A release note or customer claim must say which workload, hardware, interpreter, Node version and sample set produced the result.

A valid receipt proves only that the recorded corpus passed under the recorded tool version, settings and artifact digests. It does not prove universal semantic equivalence for unseen inputs.

## Phase 2 stateful replay acceptance

Phase 2 stateful replay is accepted only when the following additional checks pass:

| Gate | Required result | Failure disposition |
|---|---:|---|
| Disposable state | PostgreSQL resources use OxideLift-scoped random names and are destroyed after success, failure, timeout and repeated cleanup | No promotion |
| Credential custody | Only the coordinator receives database credentials; reference and candidate workers run with credential-shaped environment variables stripped | Signed refusal or failed CI |
| Evidence privacy | Persisted state evidence uses the run-scoped HMAC `shadow-state-diff/v1` schema and contains no row values, primary keys, database URLs, SQL statements or credentials | No promotion |
| Provider scope | Hosted PostgreSQL providers remain refused until their credential, endpoint, retry, expiry, orphan-sweep and deletion contracts are implemented and tested | No promotion |
| Workflow containment | PostgreSQL CI uses immutable container images, SHA-pinned GitHub Actions, read-only permissions, no external secrets and bounded health checks | Failed CI |

The current PostgreSQL workflow proves the local ephemeral replay and cleanup contract. It does not activate hosted Neon, Aurora or any production database connector.
