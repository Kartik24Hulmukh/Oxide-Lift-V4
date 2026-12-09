# Threat Model

This document covers every capability authorised by `PHASE.lock`. Phase 1 controls still apply to everything in Phase 2. Phase 3 capabilities are locked and out of scope.

## Phase 1

### Assets

Customer source, verification inputs, generated Rust, signing private keys, receipts, CI credentials, and the integrity of the promotion decision.

### Trust boundaries

1. **Host to analysed repository:** repository files may be malformed or intentionally hostile.
2. **OxideLift to reference runtime:** Python/Node target code executes arbitrary language-level operations unless the static boundary catches them.
3. **OxideLift to generated candidate:** generated Rust receives attacker-controlled JSON cases.
4. **Local state to evidence consumer:** a receipt consumer must verify the embedded Ed25519 signature and digests.
5. **Pull request to CI:** forked code must not gain durable secrets or a network-enabled verification context.

### Controls

- Bounded parser/translator; unsupported syntax fails closed.
- Maximum 64 MiB input and output, maximum 1,000,000 cases, worker timeout, isolated interpreter mode, minimal environment, and no inherited cloud credentials.
- Bubblewrap unshares the network, PID, and IPC namespaces and mounts the host root read-only. Production mode requires this control.
- Generated code forbids unsafe Rust. Cargo executes only generated manifests created by OxideLift, not arbitrary repository build scripts from the target project.
- Canonical JSON and Ed25519 signatures make receipt modifications detectable.
- Inputs are represented by SHA-256 in counterexamples by default; raw failing customer values are not written into refusal receipts.
- Output promotion occurs only after compile and verification gates.

### Residual risks

- Static source screening cannot make arbitrary Python/TypeScript safe. The supported subset must remain narrow.
- A malicious native interpreter dependency can escape language-level constraints. Analyse untrusted projects in an ephemeral VM without host credentials.
- Bubblewrap availability and kernel policy vary. Required mode refuses instead of falling back.
- Differential testing is finite. It demonstrates parity over the recorded corpus, not universal equivalence.
- CPU timing is noisy. Teams must provide representative warm cases and confirm results in their own workload benchmark.
- Embedded public keys prove document integrity, not organisational identity. Enterprise operation should pin expected key IDs.

## Phase 2

Phase 2 adds shadow traffic capture, offline replay, copy-on-write (CoW) state, signed canary plans and a Linux collector boundary. Its safety contract is `docs/PHASE2_SCOPE.md`; this section records the threats those rules answer.

### Phase 2 assets

- Raw production request and response values seen during shadow capture.
- Persisted shadow events, replay cases, discrepancy clusters and state diff evidence.
- Copy-on-write branches, their manifests, and any hosted provider API key.
- The coordinator-owned proxy socket directory planned for hosted CoW replay.
- Signed replay receipts, refusals, readiness reports and canary plans.
- The collector capability decision and its evidence.
- The disposable PostgreSQL service and fixture data used in CI.

### Phase 2 trust boundaries

1. **Production traffic to shadow capture:** HAR, OTLP/JSON and collector fixtures carry customer values and may be malformed or oversized.
2. **Shadow capture to persisted events:** anything written to disk outlives the request and may be shared as evidence.
3. **Replay coordinator to reference and candidate handlers:** both handlers run untrusted code against recorded cases.
4. **CoW provider to candidate:** a branch endpoint handed to candidate code can reveal topology or credentials.
5. **Coordinator proxy socket to candidate sandbox:** the planned hosted-CoW path exposes one private Unix socket directory inside the sandbox.
6. **State diff to evidence consumer:** row identities can reveal sequential or guessable keys.
7. **Canary plan to deployment system:** a plan that executes itself would turn evidence into an unreviewed release.
8. **Collector to kernel:** an eBPF program runs with kernel privilege and could read payloads.
9. **Evidence consumer to signer:** a valid signature from an unknown key is not approval.
10. **CI database service to test logs:** fixture data and connection strings can leak through output.

### Phase 2 controls

- **Shadow capture is value-free on disk.** Structural fingerprints keep types and shapes, not values. Sensitive field names collapse to a type marker with no length, and value-like route segments collapse to `{opaque}` while static route names stay readable. A privacy regression corpus proves seeded values never persist.
- **Capture is bounded and fail-open.** The spool caps events, per-event bytes, total bytes and overhead, drops instead of blocking, and never raises into the caller. Malformed HAR and OTLP records are dropped and counted.
- **Replay is isolated and strict.** Required mode runs both handlers under Bubblewrap with network, PID and IPC namespaces unshared. A receipt is signed only at 100% parity with effective isolation; anything less writes a signed refusal. Discrepancy clusters carry classes and shapes, never raw payloads.
- **Receipts bind their inputs.** `shadow-replay/v1` receipts are validated field by field, and source binding re-hashes both handlers and the case file. Verification can require an allowlisted signer.
- **Copy-on-write cleanup is guaranteed and contained.** Branches are destroyed on success, failure and cancellation; cleanup failure is an error, not a warning. The local provider rejects traversal, absolute, drive-letter and symlink-escape paths and never deletes outside its root. CLI manifests are signed and root-bound; an expired manifest can authorise cleanup only after signature, trusted-signer, root and branch-ID checks pass; quarantines are bound to the signed branch ID.
- **Hosted endpoints never reach candidates.** `ensure_endpoint_safe()` refuses every non-local provider before a candidate starts and never echoes the endpoint. Neon and Aurora stay `contract-only` until the proxy in `docs/COW_LOCAL_PROXY.md` and its acceptance tests land.
- **The proxy socket bind is opt-in and fail-closed.** When requested, the sandbox hides the host `/run` with a tmpfs, binds only the coordinator directory read-only at `/run/oxidelift-cow`, and pins `OXIDELIFT_COW_ENDPOINT` to that alias. The host directory must be absolute, an existing directory, mode `0700` and owned by the coordinator user; violations are refused without echoing the path. Without the option, the sandbox command is unchanged.
- **State diff identities are keyed per run.** Row identities use an HMAC with a run-scoped key that is never persisted, so evidence cannot be reversed by dictionary attack on sequential keys.
- **Canary plans are inert.** Plans are signed with `automatic_execution: false` and approval required; verification rejects any plan claiming otherwise. OxideLift calls no deployment API.
- **The collector is metadata-only and refuses to attach.** It is disabled by default, captures no payloads, IP address values or TLS keys, sanitises host kernel strings before they enter evidence, and refuses with `no_audited_attach_backend`. CI rejects payload-reading APIs and fields in the eBPF and ABI sources and audits `collector/Cargo.lock` for advisories, licences, bans and yanked crates.
- **CI database data stays contained.** The PostgreSQL service image is pinned by digest and requires a password that exists only for that disposable service. Fixtures use randomised schemas and a role that cannot log in; credentials stay in the test coordinator; failing output is suppressed and generated evidence is scanned for seeded markers.

### Phase 2 residual risks

- Raw values exist in memory during capture and replay. Value-free persistence does not protect a compromised host process.
- Structural fingerprints reveal shape: field names, types, nesting and size buckets. Treat persisted events as confidential.
- Name-based redaction only knows the sensitive names it lists. A secret in an innocuously named field is reduced to a fingerprint but its field name and type still persist.
- The proxy socket directory is validated before Bubblewrap mounts it. A same-user process could change it between check and mount, so the coordinator must create it fresh and own the runtime parent.
- The proxy itself is not implemented. Until it lands, hosted CoW replay is unavailable by design, not merely untested.
- A disposable database branch limits damage but does not filter SQL. A hostile candidate can do anything that branch role allows until the branch is destroyed.
- No eBPF attach backend ships. Kernel-level capture has had no attach-time security review and must not be enabled outside the documented gate.
- Canary approval is a human process. A signed plan proves who generated it, not that the approver understood it.
- Benchmark CPU evidence on shared CI runners is noisy and supports the release floor, not production capacity planning.
