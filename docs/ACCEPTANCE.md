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
| Distribution | Built wheel and sdist pass metadata/content checks and install in clean Python 3.11 and 3.13 environments; installed CLI smoke tests run from temporary directories | No release |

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
6. Both built distributions pass `twine check`, the explicit archive-content allow/deny gate, and clean-install CLI smoke tests on Python 3.11 and 3.13. Smoke CLI commands perform no network access except normal package dependency installation into the temporary environment.

Run the local distribution gate from the repository root:

```bash
python -m pip install ".[dev]"
python -m build
python -m twine check dist/*.whl dist/*.tar.gz
python scripts/smoke_test_distribution.py \
  --wheel dist/oxidelift-0.2.0-py3-none-any.whl \
  --sdist dist/oxidelift-0.2.0.tar.gz
```

## Phase 2 eBPF collector acceptance

The collector boundary is not production-enabled until every check in
`docs/EBPF_COLLECTOR.md` is independently satisfied. The current implementation
does not ship a loadable object and `collector run` must refuse at the missing
attach backend. CI validates the strict schema, value-free fixture conversion,
resource refusals, signature trust, stable host crates, audit/license policy,
and prohibited API scan. Fixture tests and CI must not be reported as a kernel
attach test or as measured production overhead.
