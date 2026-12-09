# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## [Unreleased]

### Added

- A fail-closed coordinator-owned local PostgreSQL proxy lifecycle boundary verifies an approved executable version and digest, launches with anonymous memory-backed configuration, exposes only fixed Unix-socket aliases, and performs bounded idempotent cleanup. No proxy digest or hosted provider is approved yet.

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
- Signed `shadow cow create`, `destroy` and `verify-cleanup` commands for cross-process local CoW lifecycle operations.
- Run-scoped HMAC row-state comparison that emits signed, value-free structural change evidence.
- A privacy regression corpus for nested credentials, PII-shaped data, malformed records, dynamic routes and large bodies.
- Clean wheel and source-distribution installation smoke tests.
- PostgreSQL stateful replay and cleanup proof in CI.
- Required Python and TypeScript benchmark acceptance with 100% parity and at least 40% median CPU reduction.
- Exact-tag release validation before build and publication.
- A coordinator-owned private Unix-socket directory bind for future hosted CoW proxying without weakening Bubblewrap network isolation.

### Changed

- Route normalisation replaces identifier-like segments with `{opaque}` while preserving static route vocabulary.
- Copy-on-write candidate endpoints are validated before execution; hosted endpoints remain refused.
- Generic CoW lifecycle TTL validation uses each provider's documented maximum.
- Release-critical GitHub Actions are pinned to full commit SHAs.

### Security

- Shadow replay failures produce signed refusals rather than silent downgrades.
- Candidate handlers never receive copy-on-write provider credentials.
- Hosted copy-on-write endpoints are refused before candidate launch until a coordinator-owned local proxy is fully proven.
- Local CoW deletion requires a trusted signed manifest bound to the exact provider root.
- Failed local CoW deletion remains retryable after quarantine rename.
- Collector payload, body, header, address and credential capture remain prohibited.

[Unreleased]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.2.0
