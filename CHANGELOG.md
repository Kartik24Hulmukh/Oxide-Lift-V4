# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## Unreleased

### Security

- Proxy launch now distinguishes source-archive provenance from executable approval. The production registry has no approved PgBouncer executable digest and therefore refuses launch until a reproducible binary is independently reviewed.
- Proxy leases bind the exact executable path, SHA-256, version and filesystem identity. The lifecycle copies those revalidated bytes into a sealed executable memfd and launches that descriptor, refusing path replacement, symlink substitution, inode changes and digest changes before process creation.
- Proxy configuration uses a separately sealed memfd. Cleanup attempts every stage and remains retryable until the process, both descriptors and the Unix socket are gone.

## [0.2.0] - 2026-12-09

### Added

- Phase 1 local hot-path discovery, bounded Python/TypeScript-to-Rust generation, differential verification, signed evidence, atomic sync and cross-platform validation.
- Phase 2 privacy-preserving shadow ingestion, hermetic replay, value-free discrepancy evidence, signed inert canary plans and a deterministic local CoW provider.
- Signed local CoW lifecycle operations with trusted cleanup, retryable quarantine handling and provider-aware TTL validation.
- Metadata-only collector ABI and fail-closed controller. No attachable eBPF object is shipped.
- Privacy regression fixtures, route redaction, clean wheel/sdist installation, PostgreSQL stateful replay cleanup and aggregate release-readiness gates.
- Deterministic Python and TypeScript benchmarks enforcing 100% observed parity and at least 40% median CPU reduction.
- Coordinator-owned Unix-socket proxy contract, sandbox bind, launch gate and Linux lifecycle boundary. Hosted Neon and Aurora connectors remain refused pending the Unreleased executable and real-integration proofs.

### Security

- Raw request/response values, credentials and signing keys remain absent from persisted events and evidence.
- Hosted CoW endpoints are refused before candidate launch; only the local provider may expose its path through `OXIDELIFT_COW_ENDPOINT`.
- Bubblewrap required mode retains network, PID and IPC isolation.
- Distribution archives are checked for traversal, links, special files, private-key-like files and inconsistent metadata.
- Supply-chain checks keep yanked dependencies denied and actions SHA-pinned.
- Expected refusal and failure paths remain signed and fail closed.

## [0.1.0] - 2026-12-07

### Added

- Initial local OxideLift discovery, compile, verify and sync workflow.

[Unreleased]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.2.0
[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
