# Phase 2 Scope and Safety Contract

## Authorization

The founder explicitly unlocked Phase 2 on 2026-12-07. `PHASE.lock` is authoritative. Phase 1 remains supported.

## Build order

1. **Foundation:** canonical shadow-event schema, local structural fingerprints, bounded spool, signed evidence, offline replay and discrepancy clustering.
2. **Fallback ingestion:** OpenTelemetry and HAR adapters. These are the first production-usable capture paths because they do not require a privileged kernel component.
3. **Stateful replay:** a CoW PostgreSQL provider protocol, deterministic local filesystem provider for tests and offline development, strict branch lifetime cleanup, and provider-specific connectors only after their credentials and endpoint scopes are documented. Hosted providers additionally require the coordinator-owned Unix-socket proxy contract in `docs/COW_LOCAL_PROXY.md`; until its implementation proofs land, hosted endpoints are refused at the candidate boundary.
4. **Human-approved canary plans:** generate signed progression plans and readiness evidence. Do not call deployment APIs automatically.
5. **Linux collector:** keep eBPF capture in a separately audited component. The current increment establishes the strict metadata ABI, Aya ring-buffer crate, userspace capability controller and fixtures; it deliberately ships no attachable object and fails closed at the attach boundary.

## Data boundary

Raw request/response payloads may exist only in bounded process memory while being transformed or replayed. They must not be written to receipts, logs, discrepancy stores or external services. Persisted evidence contains:

- schema fingerprints
- payload size buckets
- content-type class
- status class
- timing buckets
- mismatch class
- one-way hashes over canonical structure, never raw values

Headers and fields matching secret, credential, authorization, cookie, token, password, session, email, phone, address, name or payment identifiers are treated as sensitive. Unknown fields default to sensitive values with type/shape retained.

## Isolation boundary

Reference and candidate replay execute in the existing required network sandbox. Candidate code never receives provider credentials. A stateful replay coordinator may communicate with an allowlisted local database proxy outside the candidate sandbox; that exception must be explicit in evidence and covered by cleanup tests. The hosted endpoint stays coordinator-only; the sandbox receives only a private Unix-domain socket directory and retains network namespace isolation.

## Resource and blast-radius policy

- Production shadow handling is asynchronous and passive.
- Queue saturation, CPU budget exhaustion, memory budget exhaustion or parser failure drops shadow work and increments a local counter.
- The primary request path must not block, retry or fail because shadow work failed.
- Defaults: at most 2% collector CPU, 256 MiB resident memory, 1,000 queued events and 1 MiB per event. Limits are configurable only toward stricter values unless an operator explicitly opts in.
- Marketing claims use measured overhead. The implementation must not claim zero overhead.
- Collector enablement additionally requires Linux, root or effective `CAP_BPF`/`CAP_SYS_ADMIN`, readable `/sys/kernel/btf/vmlinux`, resource headroom, an explicit `--enable`, and a digest-pinned object. No hook is attached until the object and attach backend are independently reviewed.

## Signed outcomes

Every replay batch ends in exactly one signed outcome:

- `verified`: 100% observed parity, source and case digests recorded, isolation effective, all configured state diffs pass
- `refused`: any mismatch, isolation failure, malformed input, resource-policy violation, unavailable CoW provider or cleanup failure

Phase 2 replay receipts have their own schema validator and verify against the
same explicit trusted-key allowlist used by consumers. Optional artifact
verification binds both handler source files and the canonical replay-case
digest. Canary plans accept Phase 1 receipts or these Phase 2 receipts only
through their exact schema-specific verifier.

## Explicit non-goals

- no automatic production traffic shifting
- no raw-payload upload or cloud data plane
- no general-purpose packet sniffer
- no TLS-key extraction or secret persistence
- no C/C++ migration, ABI extraction, REA or R2C2
- no claim of universal protocol or framework coverage

## Acceptance gates

Phase 2 is releasable only when CI proves:

1. deterministic fingerprint output for semantically equivalent structures
2. sensitive-value changes do not alter persisted value material because values are never persisted
3. bounded queues drop safely under pressure
4. offline replay is network-isolated and requires 100% parity
5. discrepancy clusters contain no raw payloads
6. CoW branches are destroyed on all exit paths
7. canary plans remain inert until separately approved by a human
8. all signed evidence verifies against an explicit trusted-key allowlist
9. the eBPF collector remains disabled until capability, resource, object and attach checks pass; fixture mode is never accepted as a kernel attach proof
