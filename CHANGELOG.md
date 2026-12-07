# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

## [0.1.0] - Unreleased

### Added

- Local `xray` hot-path discovery for Python and TypeScript.
- Bounded Python-to-PyO3 and TypeScript-to-napi-rs safe Rust generation.
- Persistent differential verification with 100% observed parity and a minimum 40% CPU-reduction gate.
- Fail-closed Linux network isolation for production verification.
- Canonical Ed25519-signed verification and refusal receipts.
- Atomic dual-sync promotion with rollback preservation.
- Cross-platform Python validation and generated Rust end-to-end CI.
- Immutable GitHub Action references, Dependabot, repository-contained Python and Rust supply-chain audits, release provenance, and trusted PyPI publishing gates.

### Security

- Unsupported source is refused instead of translated speculatively.
- Generated business logic forbids handwritten unsafe Rust.
- A frozen runtime-only Python requirements report and every generated Cargo dependency graph are checked for known advisories and disallowed licences.
- Generated PyO3 crates require PyO3 0.25, above the patched floor for RUSTSEC-2025-0020 (GHSA-pph8-gcv7-4qj5); a regression test blocks any downgrade below 0.24.1.
- Source, samples, counterexamples, credentials, and signing keys remain local by default.

[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
