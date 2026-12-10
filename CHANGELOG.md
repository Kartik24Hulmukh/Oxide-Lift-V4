# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## Unreleased

### Security

- Proxy process launch is now bound to an immutable executable capability. The launch gate authenticates an approved executable digest, device, inode, size and mode; the lifecycle reopens and rehashes the same identity immediately before executing it through `/proc/self/fd`. The production digest remains empty until real integration evidence is reviewed, so hosted proxy launch fails closed.
- Anonymous proxy configuration descriptors are sealed against writes, growth and shrinkage before launch. Partial startup attempts every cleanup stage, and failed shutdown remains retryable until the process, descriptor and socket are all gone.

## [0.2.0] - 2026-12-09

### Added

- Phase 2 unlocked by the founder on 2026-12-07; `PHASE.lock` records the approval.
- Privacy-preserving structural fingerprints and canonical value-free shadow events.
- Offline OpenTelemetry and HAR ingestion with bounded fail-open spooling.
- Hermetic shadow replay, discrepancy clustering, signed receipts and inert canary plans.
- Signed local CoW lifecycle commands and trusted cleanup manifests.
- A fail-closed metadata collector boundary with signed capability/refusal evidence. No attachable eBPF object is shipped.
- Deterministic privacy fixtures, route redaction and clean-install distribution gates.
- Digest-bound Python and TypeScript benchmark acceptance requiring 100% parity and at least 40% median CPU reduction.
- Ephemeral PostgreSQL stateful replay with coordinator-only credentials and cleanup proof.
- Required aggregate release-readiness and exact-tag validation gates.
- The coordinator-owned Unix-socket proxy contract, sandbox bind, launch gate and Linux process lifecycle. Hosted providers remain refused.

### Security

- Raw payloads, credentials and signing keys remain local and absent from persisted evidence.
- Candidate handlers never receive provider or PostgreSQL administrator credentials.
- Hosted endpoints refuse before candidate launch; only the local provider may expose its path.
- Local CoW cleanup requires trusted signed, root-bound control state and remains retryable after quarantine.
- Shadow replay requires effective network isolation, trusted signatures and 100% observed parity.
- Distribution archives refuse traversal, links, special files, private-key-like files and generated evidence.
- The collector refuses operational attachment because no reviewed eBPF object or privileged proof exists.
- Neon and Aurora remain contract-only pending proxy and provider-specific live proofs.

## [0.1.0] - 2026-12-07

### Added

- Local `xray` discovery, bounded Python/TypeScript-to-Rust generation, differential verification and atomic promotion.
- Canonical Ed25519-signed receipts/refusals, cross-platform CI, Rust E2E and supply-chain gates.

[0.2.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.2.0
[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
