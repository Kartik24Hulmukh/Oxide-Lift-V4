# Coordinator-owned local PostgreSQL proxy contract

## Status

Steps 1–4 of issue #121 are implemented as fail-closed boundaries. The launch gate now distinguishes source provenance from executable approval and binds the lifecycle to an immutable executable capability. The production executable digest remains intentionally unapproved until the real Linux integration proof is independently reviewed.

This document does not approve a hosted copy-on-write connector. `neon` and `aurora` remain `contract-only`; every non-`local` endpoint continues to refuse.

## Security objective

Candidate code may access one disposable PostgreSQL branch without learning or receiving any hosted endpoint, hostname, port, region, project/account identifier, database, role, credential, TLS material or provider token. Candidate code sees only a fixed Unix-socket alias inside the required Bubblewrap sandbox.

## Executable trust boundary

The PgBouncer source-release SHA-256 proves source provenance only. It never authorises an installed binary.

A process may start only when all of these are true:

1. The registry contains an independently reviewed executable SHA-256.
2. The launch gate opens a regular, executable, bounded file without following a symlink.
3. The opened file hashes to the reviewed executable digest.
4. Its reported version is at least 1.26.1.
5. The in-memory lease records canonical path, digest, version, device, inode, size and mode.
6. Immediately before launch, the lifecycle reopens without following a symlink, rechecks identity and digest, and executes `/proc/self/fd/<n>` while retaining that descriptor across `exec`.

This prevents a caller from validating one executable and launching another, including same-path replacement after validation. No capability is serialised.

## Transport and configuration

- Linux and required-mode Bubblewrap are mandatory for the first implementation.
- Candidate transport is an `AF_UNIX` stream socket exposed only at `/run/oxidelift-cow`.
- Bubblewrap retains network, PID and IPC isolation.
- Proxy configuration is written to a Linux `memfd`, sealed against writes, growth and shrinkage, and inherited only by the proxy.
- Credentials never enter argv, the ordinary environment or a filesystem-backed configuration.
- Standard streams use `DEVNULL`; no proxy output is retained and no pipe can backpressure the process.
- The socket must be mode `0600` inside a validated mode-`0700` coordinator-owned directory.

## Lifecycle and cleanup

One proxy belongs to one branch and one replay operation. Startup and shutdown attempt every cleanup stage even when another stage fails. Process, configuration descriptor and socket cleanup are tracked independently, so a failed cleanup remains retryable and the lifecycle is marked closed only when every resource is gone.

Cleanup runs before branch deletion after success, handler failure, timeout, cancellation, readiness failure and partial startup. Provider mutations retain the no-blind-retry rules in `docs/COW_PROVIDERS.md`.

## Resource limits

| Resource | Limit |
|---|---:|
| Proxy processes per replay | 1 |
| Candidate client connections | 16 |
| Upstream server connections | 4 |
| Startup timeout | 15 seconds |
| Shutdown grace period | 5 seconds |
| Configuration size | 64 KiB |
| Approved executable size | 64 MiB |
| Runtime lifetime | no longer than branch TTL |

## Promotion rule

The executable digest remains empty until a reproducible PgBouncer 1.26.1 build and a real Linux PostgreSQL + PgBouncer + Bubblewrap integration test prove:

- upstream TLS `verify-full`, including wrong-host, expired and untrusted-certificate refusal;
- a readiness query through the private socket while direct TCP is unavailable;
- unknown-user, unknown-database, unsupported-startup-option and admin-console refusal;
- connection, query, idle, buffer and total-runtime limits;
- absence of fake endpoint, credential, branch, project and account markers from every output;
- cleanup after success, failure, timeout, cancellation and every partial-start stage.

The proxy, one hosted provider implementation, provider cleanup/orphan proof and registry promotion must be reviewed together. A status-only change cannot approve Neon or Aurora.
