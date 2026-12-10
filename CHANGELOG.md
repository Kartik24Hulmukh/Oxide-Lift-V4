# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## Unreleased

### Security

- Proxy launch distinguishes source-archive provenance from executable approval. The production registry has no PgBouncer executable digest and refuses launch until a reproducible binary is independently reviewed.
- Proxy leases bind the exact executable path, SHA-256, version and filesystem identity. The lifecycle copies revalidated bytes into a sealed executable memfd and launches that descriptor, refusing path replacement, symlink substitution, inode changes and digest changes before process creation.
- Proxy configuration uses a separate sealed memfd. Cleanup attempts every stage and remains retryable until the process, both descriptors and Unix socket are gone.

## [0.2.0] - 2026-12-09

### Added

- Phase 2 unlocked by the founder on 2026-12-07; `PHASE.lock` records the approval.
- Privacy-preserving structural fingerprints that describe payload shape without retaining values.
- A canonical shadow-event schema whose persisted form holds only routes, classes, buckets and fingerprints.
- Offline OpenTelemetry (OTLP/JSON) and HAR ingestion adapters that drop malformed records instead of raising.
- A bounded, fail-open spool with explicit resource budgets and measured collector overhead.
- Hermetic shadow replay of two local handlers inside the required network sandbox.
- Value-free discrepancy clustering with mismatch classes and structural evidence.
- Copy-on-write database branch lifecycle contracts that destroy branches on success, failure and cancellation.
- Signed, inert canary plans that require separate human approval and never call a deployment API.
- `oxidelift shadow ingest`, `oxidelift shadow replay`, `oxidelift shadow canary plan` and `oxidelift shadow canary verify`.
- Dedicated `shadow-replay/v1` validation, source/case digest binding and trusted-signer verification; Phase 2 receipts can now drive inert canary plans.
- A deterministic local filesystem CoW provider for offline development and tests.
- Signed `shadow cow create`, `destroy`, and `verify-cleanup` control operations for cross-process local-branch cleanup.
- A separate Aya-based metadata collector ABI, fail-closed capability controller, deterministic fixture ingestion, and signed refusal/capability evidence. No attachable eBPF object is shipped.
- `oxidelift shadow collector doctor`, `run`, `ingest-fixture`, and trusted `verify-evidence` operations.
- Deterministic HAR and OTLP/JSON privacy fixtures and regression tests covering malformed records, sensitive markers, normalised routes, buckets and output files.
- A blocking clean-install distribution gate for the wheel and source distribution on Python 3.11 and 3.13.
- The Neon copy-on-write annex records the vendor-verified API key scope, branch creation, connection URI, deletion and expiration contract. The connector remains refused until the implementation checklist is complete.
- A deterministic benchmark corpus, runner and nightly workflow that measure the reviewed corpus inside the required network sandbox and gate the result on the reviewed baseline.
- An opt-in PostgreSQL stateful replay proof that projects committed database transitions into hermetic replay cases and verifies disposable-schema cleanup on every exit path.
- A required release-readiness gate that proves isolated shadow replay, PostgreSQL stateful replay cleanup, and benchmark parity and CPU reduction on every pull request.
- A coordinator-owned local PostgreSQL proxy contract for hosted CoW replay, using a private Unix-domain socket while retaining Bubblewrap network isolation. Hosted connectors remain refused until its implementation proofs land.
- An optional coordinator-owned Unix-socket sandbox bind that exposes a private socket directory to candidate code only at the fixed `/run/oxidelift-cow` alias.
- A fail-closed `LocalProxyBackend` launch gate and in-memory `ProxyLease` for the coordinator-owned proxy.
- A Linux-only `LocalProxyLifecycle` that starts, checks readiness for and stops one coordinator-owned proxy process with anonymous descriptor-backed configuration, a minimal environment, `DEVNULL` streams and private Unix-socket readiness.

### Security

- Raw request and response payloads are never written to events, receipts, refusals or discrepancy evidence.
- Privacy regressions assert fake sensitive markers are absent from event JSONL, replay receipts, canary plans, discrepancy evidence, warnings and CLI output.
- Sensitive field names collapse to a type marker with no length or value material.
- Value-like path segments collapse to `{opaque}` while static route vocabulary remains readable.
- Shadow replay receipts require effective network isolation and 100% observed parity.
- Shadow replay failures produce signed refusals rather than silent downgrades.
- Candidate handlers never receive copy-on-write provider credentials.
- Copy-on-write candidate endpoints are checked before execution; URL user information, credential-shaped fields, encoded delimiters, control characters, fragments and oversized values are refused without echoing the endpoint.
- Hosted copy-on-write endpoints are refused before candidate launch until a coordinator-owned local proxy exists; only the local filesystem provider may expose its path through `OXIDELIFT_COW_ENDPOINT`.
- The coordinator-owned Unix-socket sandbox bind hides host `/run` behind a tmpfs and exposes only a private coordinator-owned directory at the fixed alias.
- The proxy launch gate and sandbox bind share the reviewed socket-directory validator. Hosted connection material stays coordinator-only.
- The proxy lifecycle refuses outside Linux, rejects unsafe executables and configuration, never captures proxy output, checks private socket readiness and performs bounded process-group cleanup.
- Generic copy-on-write lifecycle TTL validation uses each registered provider's documented maximum.
- Local CoW deletion requires a trusted signed manifest bound to the exact provider root; symlinks, reparse points, special files and overlapping roots are refused.
- Failed local CoW deletion remains retryable after quarantine rename, and cleanup finalisation is refused while any owned or unattributed legacy quarantine directory remains.
- Canary plans that claim automatic execution are rejected during verification.
- The implementation records measured collector overhead and never claims zero overhead.
- Replay receipt source and case digests are checked against explicit local artifacts, and receipt signatures are checked independently from signer trust.
- The collector refuses by default, rejects unsupported attachment conditions, and never claims fixture or host-crate checks as kernel attachment proof.
- Distribution archives are rejected for path traversal, links, special files, private-key-like files, generated evidence or inconsistent package metadata before installation.
- Benchmark tolerance can never lower 100% parity or the 40% CPU-reduction floor.
- The collector lockfile keeps yanked dependencies denied.
- The stateful replay coordinator holds the only database credential and keeps handlers free of connection, SQL and credentials.
- Hosted proxy configuration containing provider secrets stays in anonymous coordinator-owned memory; the candidate receives only the private Unix-socket directory and fixed aliases.

## [0.1.0] - 2026-12-07

### Added

- Local `xray` hot-path discovery for Python and TypeScript.
- Bounded Python-to-PyO3 and TypeScript-to-napi-rs safe Rust generation.
- Persistent differential verification with 100% observed parity and a minimum 40% CPU-reduction gate.
- Fail-closed Linux network isolation for production verification.
- Canonical Ed25519-signed verification and refusal receipts.
- Atomic dual-sync promotion with rollback preservation.
- Cross-platform Python validation and generated Rust end-to-end CI.
- Immutable GitHub Action references, Dependabot, supply-chain audits, release provenance and trusted PyPI publishing gates.
- Public signing-key inspection and allowlisted signer verification for receipts and refusals.
- Receipt artifact verification against promoted files, including digest, path-safety and unlisted-file checks.

### Security

- Unsupported source is refused instead of translated speculatively.
- Generated business logic forbids handwritten unsafe Rust.
- Source, samples, counterexamples, credentials and signing keys remain local by default.
- A receipt is trustworthy only when its signer key ID is checked against an explicit consumer allowlist.

[Unreleased]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.2.0
[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
