# Coordinator-owned local PostgreSQL proxy contract

## Status

The reusable Linux launch boundary exists, but no production proxy executable is approved and no hosted connector is active. `neon` and `aurora` remain `contract-only`. The first implementation target is Linux with Bubblewrap in required mode; other operating systems refuse.

## Security objective

Candidate code may access one disposable PostgreSQL branch without learning or receiving any hosted endpoint, hostname, port, region, project or account identifier, database name, role, credential, TLS material or provider API token. The candidate receives only the fixed `/run/oxidelift-cow` Unix-socket alias and fixed non-secret user/database aliases.

## Executable approval boundary

A source archive digest is provenance only. It never authorises an installed executable.

Production launch requires a separately reviewed SHA-256 of the reproducibly built PgBouncer executable. `LocalProxyBackend` opens the installed executable with no-follow semantics, checks that it is a bounded regular executable, hashes the opened descriptor, checks the reported version and returns an immutable in-memory capability containing the canonical path, digest, version and filesystem identity.

Immediately before process creation, `LocalProxyLifecycle` reopens that path with no-follow semantics, checks the capability identity, copies the exact approved bytes into an anonymous executable memfd, rechecks source identity and digest, seals the copied descriptor, and launches `/proc/self/fd/<n>`. A different path, symlink replacement, inode substitution, changed size/mode or changed bytes refuses before process creation.

The committed production registry intentionally has no executable digest until a reproducible PgBouncer 1.26.1 build and independent review establish one. The default behaviour is refusal.

## Process and configuration boundary

- Linux and `memfd_create` are mandatory.
- Configuration is bounded to 64 KiB, contains no NUL and is written to a separate sealed memfd.
- Configuration and executable descriptors are inherited only by the proxy process.
- No hosted material appears in argv or the ordinary environment.
- stdin, stdout and stderr are connected to `DEVNULL`; output cannot retain secrets or block on undrained pipes.
- The process starts in a separate session for bounded process-group termination.
- Readiness requires a mode-0600 Unix socket in a validated mode-0700 coordinator-owned directory.
- A non-socket, symlink or broadly accessible endpoint refuses and is never silently deleted.
- Candidate code sees only `OXIDELIFT_COW_ENDPOINT=/run/oxidelift-cow`.

## Cleanup contract

Cleanup always attempts process termination, configuration-descriptor closure, executable-descriptor closure and socket removal. Failure in one stage does not skip later stages. A resource is marked released only after that stage succeeds, so a second call retries remaining process or filesystem cleanup. The capability is closed only when every owned resource is gone.

The same reverse cleanup applies after success, handler failure, timeout, cancellation and partial startup. A cleanup failure is a loud, bounded, value-free error.

## Resource limits

| Resource | Limit |
|---|---:|
| Proxy processes per replay operation | 1 |
| Candidate client connections | 16 |
| Upstream server connections | 4 |
| Proxy startup timeout | 15 seconds |
| Proxy shutdown grace period | 5 seconds |
| Configuration bytes | 64 KiB |
| Approved executable bytes | 64 MiB |
| Coordinator runtime lifetime | no longer than branch TTL |

## Promotion rule

A proxy-only change cannot approve Neon or Aurora. Activation requires one reviewed change that includes:

1. Reproducible PgBouncer build and exact executable digest approval.
2. Real Linux PostgreSQL + PgBouncer + Bubblewrap proof.
3. Upstream TLS `verify-full`, including wrong-host, expired and untrusted certificate refusals.
4. Fixed-user/database mapping and refusal of unknown users, databases, startup options and admin console access.
5. Connection, query, idle, buffer and total-runtime limits.
6. No hosted marker in candidate state, argv, environment, mounts, output, exceptions, logs or evidence.
7. Cleanup after success, failure, timeout, cancellation and every partial-start stage.
8. Provider-specific branch creation, isolation, expiry, orphan enumeration and deletion proof.
9. Registry status change reviewed with the evidence above.

Until all items pass, hosted stateful replay remains refused and the local filesystem provider remains the only implemented CoW provider.
