# Coordinator-owned local PostgreSQL proxy contract

## Status

This document fixes the security and lifecycle contract for issue #121. The sandbox socket bind and the fail-closed local lifecycle boundary are implemented. No proxy executable digest is approved yet, no hosted provider is active, and `neon` and `aurora` remain `contract-only`.

The first implementation target is Linux with Bubblewrap in required mode. Other operating systems refuse hosted stateful replay until they have an independently reviewed isolation backend with equivalent socket and process-lifecycle guarantees.

## Security objective

Candidate code may access one disposable PostgreSQL branch without learning or receiving any hosted endpoint, hostname, port, region, project or account identifier, database name, role name, credential, TLS material or provider API token.

The local proxy is a security boundary, not a convenience tunnel. It terminates the candidate-side PostgreSQL session on a private Unix-domain socket and opens the hosted TLS connection from the trusted coordinator side. It is not a SQL firewall. Damage is bounded by the disposable branch role, branch TTL and guaranteed cleanup.

## Chosen transport

The candidate-facing transport is an `AF_UNIX` stream socket in a fresh coordinator-owned runtime directory.

- The runtime directory has mode `0700` and is owned by the coordinator user.
- The socket has mode `0600` and a random, non-semantic name.
- The directory is bind-mounted into Bubblewrap at `/run/oxidelift-cow`.
- Candidate code receives fixed aliases only: endpoint `/run/oxidelift-cow`, user `oxidelift_candidate`, database `oxidelift_shadow`.
- No TCP listener is created on loopback or any other interface.
- Bubblewrap keeps `--unshare-net`; the proxy does not weaken network isolation.
- The socket directory is the only new sandbox bind.

## Proxy selection

The reviewed implementation target is PgBouncer 1.26.1 or newer in its supported release series. Version 1.26.1 fixes three security defects disclosed in 1.26.0. OxideLift still refuses all proxy launches by default because `APPROVED_PROXY_SHA256` is empty.

Promotion requires a reproducible Linux build from a pinned source tag and pinned OpenSSL/libevent dependencies. The resulting executable digest must be independently reviewed and committed with the real PostgreSQL, PgBouncer and Bubblewrap integration proof. A package-manager path or matching version string alone is insufficient.

The selected configuration must enforce:

- Unix-socket-only listening.
- Upstream `server_tls_sslmode=verify-full` with an explicit CA root.
- Session pooling for replay correctness.
- Fixed user and database mapping.
- Candidate connection limit 16 and upstream connection limit 4.
- Disabled admin and stats users.
- Quiet logging with connection/disconnection logging disabled.
- Startup, query, idle and lifetime bounds.
- No wildcard database mapping.

The hosted configuration is supplied through a Linux anonymous memory-backed file descriptor. Upstream endpoint, role, database, TLS path and credential may not appear in argv, ordinary environment variables or a filesystem-backed configuration file.

## Implemented local boundary

`src/oxidelift/shadow/local_proxy.py` now provides:

- `LocalProxyBackend`: executable version/digest checks, private runtime creation, memfd-only configuration launch, socket readiness checks and bounded cleanup.
- `ProxyLease`: an in-memory capability with only local runtime, process and fixed candidate alias state. It is never serialised.
- Fail-closed defaults: no executable digest is approved and non-Linux hosts refuse the memfd launch path.
- Value-free errors: failures do not include executable paths, socket names, endpoint fragments, configuration, credentials or captured proxy output.

`src/oxidelift/sandbox.py` accepts the private socket-directory bind while retaining network, PID and IPC isolation.

This module intentionally does not contain provider API logic and does not change the provider registry. `CowBranch.endpoint` remains unsuitable for hosted URIs. A future `HostedBranchCoordinator` must own provider credentials and feed connection material directly to `LocalProxyBackend`.

## Lifecycle state machine

One proxy belongs to exactly one CoW branch and one replay operation.

1. Validate provider policy and branch TTL.
2. Create the disposable hosted branch through the trusted coordinator.
3. Keep the hosted URI in bounded coordinator memory.
4. Create the mode-0700 runtime directory and anonymous proxy configuration.
5. Verify the proxy executable version and reviewed digest.
6. Start one proxy with minimal environment and no credential in argv.
7. Wait at most 15 seconds for a mode-0600 Unix socket and complete readiness.
8. Enter required Bubblewrap with only the socket directory bind-mounted.
9. Run reference and candidate replay through fixed aliases.
10. Stop accepting new clients and terminate active sessions.
11. Stop the proxy within a five-second grace period and verify process exit.
12. Remove socket and runtime directory.
13. Destroy the hosted branch and verify provider cleanup.

Cleanup runs in reverse order on success, handler failure, timeout, cancellation, proxy startup failure and partial provider creation. Proxy cleanup failure and branch cleanup failure are loud non-zero outcomes.

## Resource limits

| Resource | Limit |
|---|---:|
| Proxy processes per replay operation | 1 |
| Candidate client connections | 16 |
| Upstream server connections | 4 |
| Proxy startup timeout | 15 seconds |
| Proxy shutdown grace period | 5 seconds |
| Buffered bytes per direction | 1 MiB |
| Sealed configuration | 64 KiB |
| Captured proxy diagnostics | 16 KiB |
| Runtime directory lifetime | no longer than branch TTL |

Exceeding a limit refuses or terminates shadow work. It never blocks or fails the primary production request path.

## Evidence and logging boundary

Persisted evidence may record only:

- `proxy_transport: unix`
- whether upstream TLS verification was effective
- whether network isolation remained effective
- whether proxy startup, shutdown and cleanup succeeded
- connection-count and duration buckets
- provider name

Evidence, logs, exceptions and metrics must not contain socket name, host, port, region, provider identifier, branch identifier, database, role, URI, certificate contents, proxy configuration or credentials. Verbose proxy logging is forbidden.

## Remaining acceptance before provider activation

A hosted provider cannot become `connector-approved` until one reviewed change proves all of these:

1. Reproducible proxy binary build and approved digest.
2. Real PostgreSQL readiness through the Unix socket while direct TCP remains unavailable in Bubblewrap.
3. Verified upstream TLS; invalid, expired and wrong-host certificates refuse.
4. Unknown users, databases, startup options and admin-console access refuse.
5. Credential absence from environment, argv, stdin, mounted files, stdout, stderr and logs.
6. Cleanup after replay success, handler failure, timeout, cancellation and every partial-start stage.
7. Connection, buffer, statement, idle and runtime limits.
8. Value-free evidence and diagnostics under fake endpoint and credential markers.
9. Provider-specific create, isolation, expiry, orphan sweep and deletion proof.
10. Registry-status change reviewed with the proxy and provider implementation.

Until then, hosted stateful replay remains refused and the local filesystem provider remains the only implemented CoW provider.
