# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## Unreleased

### Added

- A reviewed coordinator-proxy authentication contract separates the hosted branch-role credential from the per-run candidate credential. The hosted credential is confined to the sealed configuration memfd; the candidate verifier is confined to a separate sealed auth-file memfd. Implementation remains gated by issue #121 step 5c and the live PgBouncer acceptance proof.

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
- The Neon copy-on-write annex now records the vendor-verified API key scope, branch creation, connection URI, deletion and expiration contract with retrieval date and sources. The connector remains refused until the implementation checklist is complete.
- A deterministic benchmark corpus and fail-closed policy for nightly performance and parity evidence.
- A benchmark runner and nightly workflow that measure the reviewed corpus inside the required network sandbox and gate the result on the reviewed baseline.
- An opt-in PostgreSQL stateful replay proof that projects committed database transitions into hermetic replay cases and verifies disposable-schema cleanup on every exit path.
- A required release-readiness gate that proves isolated shadow replay, PostgreSQL stateful replay cleanup, and benchmark parity and CPU reduction on every pull request.
- A coordinator-owned local PostgreSQL proxy contract for hosted CoW replay, using a private Unix-domain socket while retaining Bubblewrap network isolation. Hosted connectors remain refused until its implementation proofs land.
- An optional coordinator-owned Unix-socket sandbox bind that exposes a private socket directory to candidate code only at the fixed `/run/oxidelift-cow` alias, the first building block of the issue #121 proxy. No hosted provider is approved by this change.
- A fail-closed `LocalProxyBackend` launch gate and in-memory `ProxyLease` for the coordinator-owned proxy (issue #121 step 2). PgBouncer 1.26.1 (ISC) is the single approved binary; launch refuses when no approved spec is registered, the executable is absent, its reported version is unparseable or below 1.26.1, the upstream URI is empty, the socket directory is unsafe, or the lease TTL is outside 1 to 7200 seconds. No proxy process is started by this change; process launch and teardown arrive together in lifecycle step 4.
- A Linux-only `LocalProxyLifecycle` that starts, checks readiness for and stops one coordinator-owned proxy process (issue #121 step 4). Configuration reaches the process only through an anonymous Linux `memfd` descriptor referenced as `/proc/self/fd/<n>`, never through argv, the ordinary environment or a file on disk. The process runs in its own session with a minimal environment, all three standard streams bound to `DEVNULL`, and readiness is satisfied only by a mode-0600 Unix socket inside the already validated coordinator-owned directory.
- A reproducible PgBouncer build (`scripts/build_proxy_binary.sh`) and a manual `Proxy build` workflow (issue #121 step 5b). Two independent ephemeral VMs on one pinned builder image build the pinned source and a comparison job refuses unless both executable digests agree. Evidence records the builder image, compiler, build-time libevent/OpenSSL package versions and required shared-library sonames. The output is reviewable evidence only; the executable digest in `APPROVED_PROXY` stays pending until a separate reviewed commit records an agreed value.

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
- The coordinator-owned Unix-socket sandbox bind hides the host `/run` behind a tmpfs and exposes only a mode-0700 coordinator-owned directory at the fixed alias; a non-absolute, missing, non-directory, world-accessible or foreign-owned path is refused without echoing it, and no hosted URI, host or credential can travel through the pinned `OXIDELIFT_COW_ENDPOINT` alias.
- The proxy launch gate and the sandbox bind share one reviewed socket-directory validator, `validate_proxy_socket_dir`. `ProxyLease.connection_uri` stays coordinator-only, the generated proxy configuration never contains the upstream URI, listens on no TCP address, disables the administration and statistics consoles and connection logging, caps clients at 16 and upstream connections at 4, and requires `server_tls_sslmode = verify-full`. Version-probe output is never echoed into errors.
- The proxy process lifecycle refuses before any mutation outside Linux, refuses a symlinked, non-regular or non-executable binary, refuses empty, oversized or NUL-bearing configuration, and never captures proxy output into a pipe that could retain secret-bearing text or stall on backpressure. The coordinator's configuration descriptor is closed on every readiness exit, a non-socket endpoint is refused and never unlinked, shutdown terminates the whole process group with a bounded grace period before escalating, repeated cleanup is idempotent, and a startup failure removes the process, the descriptor and the socket before the original refusal propagates.
- The proxy launch gate binds approval to exact executable bytes and filesystem identity; its version probe runs through the already-open descriptor, and the lifecycle revalidates the approved capability before copying the executable into a sealed memfd for launch. Path replacement after approval is refused before any proxy process can start.
- The reproducible proxy build verifies the pinned source SHA-256 before extracting any file, fetches only over HTTPS, and never edits the repository. A regression test binds the build script's pinned source digest and version to `APPROVED_PROXY`, so the reviewed executable digest always describes the binary the launch gate approves. The manual, read-only and secret-free workflow fixes the builder image rather than following a floating runner label, and emits the dynamically linked dependency context that the executable digest itself does not pin.
- Generic copy-on-write lifecycle TTL validation uses each registered provider's documented maximum instead of a hardcoded local-provider ceiling.
- Local CoW deletion requires a trusted signed manifest bound to the exact provider root; symlinks, reparse points, special files and overlapping roots are refused.
- Failed local CoW deletion remains retryable after quarantine rename, and cleanup finalisation is refused while any owned or unattributed legacy quarantine directory remains.
- Canary plans that claim automatic execution are rejected during verification.
- The implementation records measured collector overhead and never claims zero overhead.
- Replay receipt source and case digests are checked against explicit local artifacts, and receipt signatures are checked independently from signer trust.
- The collector refuses by default, rejects non-Linux/missing-capability/missing-BTF conditions, and never claims fixture or host-crate checks as kernel attachment proof.
- Distribution archives are rejected for path traversal, links, special files, private-key-like files, generated evidence, or inconsistent package metadata before installation.
- The Neon provider contract forbids automatic retries of ambiguous create or delete mutations and requires a project-scoped API key for one non-production project.
- Benchmark tolerance applies only to historical comparisons and can never lower 100% parity or the 40% CPU-reduction floor.
- Benchmark reports are restricted to an explicit field allowlist, record the worst observed parity rather than an average, and treat an expected refusal that compiles as a failure.
- Expected-refusal benchmarks use a temporary signing key that is never persisted in the report or uploaded artifact.
- The collector lockfile moves `serde`, `serde_core` and `serde_derive` from 1.0.229, yanked by the maintainer on 2026-12-08, to 1.0.230. The `yanked = "deny"` policy is unchanged.
- The stateful replay coordinator holds the only database credential, validates every disposable identifier before building SQL, and keeps handlers free of any connection, SQL or credential. A seeded fake marker is asserted absent from receipts, discrepancy evidence, errors, captured output and logs.
- Hosted proxy configuration containing provider secrets must stay in an anonymous coordinator-owned memory-backed descriptor; the candidate sandbox receives only the private Unix-socket directory and fixed aliases.

## [0.1.0] - 2026-12-07

### Added

- Local `xray` hot-path discovery for Python and TypeScript.
- Bounded Python-to-PyO3 and TypeScript-to-napi-rs safe Rust generation.
- Persistent differential verification with 100% observed parity and a minimum 40% CPU-reduction gate.
- Fail-closed Linux network isolation for production verification.
- Canonical Ed25519-signed verification and refusal receipts.
- Atomic dual-sync promotion with rollback preservation.
- Cross-platform Python validation and generated Rust end-to-end CI.
- Immutable GitHub Action references, Dependabot, repository-contained Python and Rust supply-chain audits, release provenance, and trusted PyPI publishing gates.
- Public signing-key inspection and allowlisted signer verification for receipts and refusals.
- Receipt artifact verification against promoted files, including digest, path-safety, and unlisted-file checks.
- Optional trusted signer enforcement in the Linux composite action.

### Security

- Unsupported source is refused instead of translated speculatively.
- Generated business logic forbids handwritten unsafe Rust.
- A frozen runtime-only Python requirements report and every generated Cargo dependency graph are checked for known advisories and disallowed licences.
- Generated PyO3 crates require PyO3 0.29 or newer, covering RUSTSEC-2025-0020, RUSTSEC-2026-0176 (GHSA-36hh-v3qg-5jq4) and RUSTSEC-2026-0177 (GHSA-chgr-c6px-7xpp); a regression test blocks any downgrade below 0.29.0.
- Source, samples, counterexamples, credentials, and signing keys remain local by default.
- A receipt is trustworthy only when its signer key ID is checked against an explicit consumer allowlist.

[0.2.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.2.0
[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
