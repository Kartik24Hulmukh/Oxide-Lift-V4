# Coordinator-owned local PostgreSQL proxy contract

## Status

This document fixes the security and lifecycle contract for issue #111 option 2. It does not approve a hosted copy-on-write connector and does not claim that the proxy exists. `neon` and `aurora` remain `contract-only`; `ensure_endpoint_safe()` continues to refuse every non-`local` provider until the implementation and all tests in this document land in the same reviewed change.

The first implementation target is Linux with Bubblewrap in required mode. Other operating systems refuse hosted stateful replay until they have an independently reviewed isolation backend with equivalent socket and process-lifecycle guarantees.

## Security objective

Candidate code may access one disposable PostgreSQL branch without learning or receiving any hosted endpoint, hostname, port, region, project or account identifier, database name, role name, credential, TLS material or provider API token.

The local proxy is a security boundary, not a convenience tunnel. It terminates the candidate-side PostgreSQL session on a private Unix-domain socket and opens the hosted TLS connection from the trusted coordinator side. It is not a SQL firewall. Damage is bounded by the disposable branch role, branch TTL and guaranteed cleanup.

## Chosen transport

The candidate-facing transport is an `AF_UNIX` stream socket in a fresh coordinator-owned runtime directory.

- The runtime directory has mode `0700` and is owned by the coordinator user.
- The socket has mode `0600` and a random, non-semantic name.
- The directory is bind-mounted into the Bubblewrap sandbox at `/run/oxidelift-cow`.
- Candidate code receives only `OXIDELIFT_COW_ENDPOINT=/run/oxidelift-cow`.
- No TCP listener is created on loopback or any other interface.
- Bubblewrap keeps `--unshare-net`; the proxy does not weaken network isolation.
- The socket directory is the only new sandbox bind. The upstream configuration, provider credential, branch identifier and coordinator runtime directory outside that bind are not mounted.

A loopback TCP listener is rejected for the first implementation. A new network namespace has its own loopback interface, so reaching a host-side loopback listener would require namespace plumbing that widens the boundary and is harder to prove than a single Unix-socket bind.

## PostgreSQL protocol boundary

The implementation uses an independently maintained PostgreSQL pooler/proxy with native Unix-socket listening and verified upstream TLS support. OxideLift does not implement a new PostgreSQL wire-protocol parser.

The candidate side uses fixed, non-secret aliases:

- user: `oxidelift_candidate`
- database: `oxidelift_shadow`
- socket directory: `/run/oxidelift-cow`

The proxy maps those aliases to the coordinator-held hosted connection. It refuses every other user, database, startup option and administrative database. The proxy administration console is disabled. Candidate-side TLS is disabled because the transport is a private Unix socket inside the same host boundary; upstream TLS is mandatory with certificate and hostname verification.

The hosted connection string and authentication material must not appear in process arguments or ordinary environment variables. Configuration containing secret material is supplied through an anonymous, coordinator-owned memory-backed file descriptor on Linux. The descriptor is inherited only by the proxy process, is never bind-mounted into the candidate sandbox, and is closed immediately after proxy startup. If the selected proxy cannot operate without persisting upstream credentials, the implementation refuses rather than writing them to a temporary file.

The implementation records and verifies the supported proxy version and executable digest before launch. A version mismatch, missing capability, failed TLS verification or unavailable memory-backed configuration path is a refusal.

## Lifecycle state machine

One proxy belongs to exactly one CoW branch and one replay operation.

1. Validate the provider policy and branch TTL before any provider mutation.
2. Create the disposable hosted branch using the provider coordinator.
3. Retrieve the hosted URI into bounded coordinator memory.
4. Create the private runtime directory and anonymous proxy configuration.
5. Start the proxy with a minimal environment and no credential in argv.
6. Wait for the Unix socket and complete a coordinator-side readiness query through it.
7. Enter the required Bubblewrap sandbox with only the socket directory bind-mounted.
8. Run reference and candidate replay. Both see only the fixed local aliases and socket directory.
9. Stop accepting new proxy clients.
10. Terminate active sessions, stop the proxy and verify that its process is gone.
11. Remove the socket and runtime directory.
12. Destroy the hosted branch and verify cleanup.

Cleanup runs in reverse order on success, handler failure, timeout, cancellation, proxy startup failure and partial provider creation. A proxy cleanup failure and a branch cleanup failure are both loud non-zero outcomes. If both the replay body and cleanup fail, the original error is preserved and receives value-free cleanup notes.

The coordinator never starts a second proxy for an ambiguous first start. It reconciles local process and socket state first. Provider create and delete mutations retain the no-blind-retry rules in `docs/COW_PROVIDERS.md`.

## Resource limits

The first implementation enforces all of these limits without an operator override:

| Resource | Limit |
|---|---:|
| Proxy processes per replay operation | 1 |
| Candidate client connections | 16 |
| Upstream server connections | 4 |
| Proxy startup timeout | 15 seconds |
| Proxy shutdown grace period | 5 seconds |
| Buffered bytes per direction | 1 MiB |
| Coordinator runtime directory lifetime | no longer than branch TTL |

Exceeding a limit refuses or terminates shadow work. It never blocks or fails the primary production request path.

## Evidence and logging boundary

Persisted evidence may record only:

- `proxy_transport: unix`
- whether upstream TLS verification was effective
- whether network isolation remained effective
- whether proxy startup, shutdown and cleanup succeeded
- connection-count and duration buckets
- provider name

Evidence, logs, exceptions and metrics must not contain the socket name, host, port, region, project/account identifier, branch identifier, database, role, connection string, certificate contents, proxy configuration or credentials.

Proxy stdout and stderr are captured into a bounded in-memory buffer, scrubbed for URI-, host- and credential-shaped material, and discarded after a value-free status is derived. Debug or verbose proxy logging is forbidden. Connection and disconnection logging is disabled.

## Required implementation structure

The implementation is split into narrow components:

- `LocalProxyBackend`: starts, checks and stops the proxy without knowing provider API credentials.
- `ProxyLease`: an in-memory capability containing only the candidate-visible socket directory and value-free lifecycle state. It is never serialised.
- `HostedBranchCoordinator`: owns the provider credential and hosted URI, creates the branch and gives upstream connection material directly to `LocalProxyBackend`.
- `sandboxed_command`: accepts an explicit read-only Unix-socket-directory bind while retaining network, PID and IPC namespace isolation.

`CowBranch.endpoint` must not hold the hosted URI. A hosted connector returns an opaque in-memory branch handle owned by the coordinator. The candidate environment is constructed from `ProxyLease`, not from `CowBranch`.

## Acceptance tests

A hosted provider cannot become `connector-approved` until deterministic tests prove every item below.

1. The candidate sees exactly the fixed socket directory and aliases, with no hosted endpoint fragment in environment, argv, stdin, mounted files, stdout, stderr or logs.
2. Bubblewrap still uses `--unshare-net`, and the only added bind is the private socket directory.
3. A candidate can complete a PostgreSQL readiness query through the Unix socket while direct TCP access remains impossible.
4. Upstream TLS uses hostname and certificate verification; invalid, expired and wrong-host certificates refuse.
5. Credentials never appear in process arguments, ordinary environment variables or a filesystem-backed configuration file.
6. The proxy refuses unknown users, databases, startup options and administrative-console access.
7. Proxy and branch cleanup succeed after replay success, handler failure, timeout and cancellation.
8. Partial startup at every lifecycle step leaves no proxy process, socket, runtime directory or provider branch.
9. Cleanup remains idempotent after the process or socket has already disappeared.
10. An ambiguous provider mutation is reconciled and is never blindly repeated.
11. Connection and buffer limits refuse excess work without affecting the primary request path.
12. Fake endpoint, hostname, credential, branch, project and account markers are absent from receipts, refusals, discrepancies, exceptions, logs and captured output.
13. The proxy executable version and digest are checked before launch, and an unapproved binary refuses.
14. A status-only registry change cannot approve Neon or Aurora while any proxy or provider checklist item remains open.
15. The provider's orphan sweep proves that no expired prefixed branch remains after the test suite.

At least one Linux integration test uses a real PostgreSQL server, the selected proxy binary and Bubblewrap. Unit tests alone cannot establish the boundary.

## Promotion rule

The proxy, one hosted connector, its provider-specific cleanup proof and the registry status change must be reviewed together. Landing a reusable proxy module does not by itself approve Neon or Aurora. If the proxy cannot satisfy any invariant above, hosted stateful replay remains refused and the local filesystem provider remains the only implemented CoW provider.
