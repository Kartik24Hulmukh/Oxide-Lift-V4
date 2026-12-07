# Changelog

All notable changes to OxideLift are recorded here. The project follows Semantic Versioning.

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

[0.1.0]: https://github.com/Kartik24Hulmukh/Oxide-Lift-V4/releases/tag/v0.1.0
