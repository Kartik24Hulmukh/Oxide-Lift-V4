# Security Policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Use GitHub's private vulnerability reporting for this repository. Include affected version, reproduction steps, impact, and any suggested mitigation. Do not include real customer source, credentials, or production payloads.

## Supported surface

Only tagged releases are supported. Phase 1 covers local source inspection, generated PyO3/napi-rs projects, sandboxed differential verification, signed receipts, and the GitHub composite action. Phase 2 additionally covers offline shadow processing and a disabled-by-default, fail-closed eBPF collector boundary.

## Security guarantees and boundaries

- OxideLift refuses unsupported source rather than asking a model to guess semantics.
- `sandbox = "required"` fails closed if network isolation cannot be established.
- Generated business logic contains no handwritten unsafe Rust and is checked before promotion.
- A receipt is trustworthy only when its signature verifies and its `signature.key_id` matches a consumer-maintained allowlist. Without an allowlist, verification proves only document self-consistency and reports `trusted: false`; use `--require-trusted` to fail closed.
- `oxidelift receipt verify --artifacts DIR` binds the receipt to generated files on disk by checking every recorded digest and rejecting unlisted files.
- Ed25519 signatures do not prove that the underlying program is correct.
- Differential verification proves equality only for executed cases. A success receipt must state the exact case count, input digest, comparator, and thresholds.
- The CLI is not a containment boundary for malicious repository maintainers. Run untrusted repositories in an ephemeral VM with no host credentials.
- The eBPF collector is separate from generated business logic, metadata-only, and disabled by default. No attachable object is shipped; the controller refuses rather than simulate kernel collection. A fixture is not a kernel proof. See `docs/EBPF_COLLECTOR.md`.

## Secret handling

Never pass secrets as CLI arguments. Do not put production payloads in checked-in JSONL. Signing keys live under `.oxidelift/`, use mode `0600`, and are excluded by `.gitignore`. CI should use ephemeral keys unless durable organisational signing is configured through a protected secret.
