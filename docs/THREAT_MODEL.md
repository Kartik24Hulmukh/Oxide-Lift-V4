# Phase 1 Threat Model

## Assets

Customer source, verification inputs, generated Rust, signing private keys, receipts, CI credentials, and the integrity of the promotion decision.

## Trust boundaries

1. **Host to analysed repository:** repository files may be malformed or intentionally hostile.
2. **OxideLift to reference runtime:** Python/Node target code executes arbitrary language-level operations unless the static boundary catches them.
3. **OxideLift to generated candidate:** generated Rust receives attacker-controlled JSON cases.
4. **Local state to evidence consumer:** a receipt consumer must verify the embedded Ed25519 signature and digests.
5. **Pull request to CI:** forked code must not gain durable secrets or a network-enabled verification context.
6. **Trusted replay coordinator to local PostgreSQL:** test-only admin credentials
   create and destroy disposable fixtures. A `NOLOGIN` role owns only the
   randomized fixture schema. Neither connection details nor SQL are passed to
   handler workers.

## Controls

- Bounded parser/translator; unsupported syntax fails closed.
- Maximum 64 MiB input and output, maximum 1,000,000 cases, worker timeout, isolated interpreter mode, minimal environment, and no inherited cloud credentials.
- Bubblewrap unshares the network, PID, and IPC namespaces and mounts the host root read-only. Production mode requires this control.
- Generated code forbids unsafe Rust. Cargo executes only generated manifests created by OxideLift, not arbitrary repository build scripts from the target project.
- Canonical JSON and Ed25519 signatures make receipt modifications detectable.
- Inputs are represented by SHA-256 in counterexamples by default; raw failing customer values are not written into refusal receipts.
- Output promotion occurs only after compile and verification gates.
- The stateful PostgreSQL E2E runs against a pinned local service with synthetic
  data and read-only workflow permissions. The coordinator applies state
  mutations and passes only database-derived snapshots to handlers. Candidate
  workers retain required network isolation, and log output is suppressed on
  test failure. This does not establish a production PostgreSQL connector,
  database proxy, or direct candidate database access.

## Residual risks

- Static source screening cannot make arbitrary Python/TypeScript safe. The supported subset must remain narrow.
- A malicious native interpreter dependency can escape language-level constraints. Analyse untrusted projects in an ephemeral VM without host credentials.
- Bubblewrap availability and kernel policy vary. Required mode refuses instead of falling back.
- Differential testing is finite. It demonstrates parity over the recorded corpus, not universal equivalence.
- CPU timing is noisy. Teams must provide representative warm cases and confirm results in their own workload benchmark.
- Embedded public keys prove document integrity, not organisational identity. Enterprise operation should pin expected key IDs.
