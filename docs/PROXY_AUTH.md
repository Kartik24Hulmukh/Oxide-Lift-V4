# Coordinator-held upstream credential for the local proxy

Status: design, 2026-12-10. Implementation gated behind issue #121 step 5c. No
code or production configuration changes with this document; the launch gate
in `src/oxidelift/shadow/proxy_backend.py` remains fail-closed.

## Problem

The coordinator-owned local PostgreSQL proxy (contract in
`docs/COW_LOCAL_PROXY.md`) brokers candidate traffic from a private Unix socket
to a hosted PostgreSQL branch created by a copy-on-write provider (Neon,
Aurora, or a future hosted equivalent). The hosted provider returns a database
URI whose authority segment contains a username and password for the branch
role. That credential must authenticate PgBouncer to the hosted server, but it
must never reach:

- the candidate process or its environment,
- the Bubblewrap sandbox,
- argv or the ordinary process environment of PgBouncer,
- any file on disk, inside or outside the sandbox,
- any stored evidence, log, or receipt,
- any uncaught exception, stack trace, or error message.

PgBouncer 1.26.1 authenticates to upstream servers using a userlist loaded
through the `auth_file` setting. A pathname on disk would place the credential
on the filesystem for the lifetime of the proxy, defeating the memfd-only
configuration contract.

## Decision

The coordinator passes the upstream userlist through a second anonymous
Linux memfd descriptor, sealed with the same policy as the configuration
descriptor, and reaches it inside the proxy address space as
`/proc/self/fd/<n>`. No pathname exists on any filesystem.

## Memfd authentication file

```
"branch_role" "SCRAM-SHA-256$<iterations>:<salt>$<stored_key>:<server_key>"
```

Only the branch-role entry is written. There is no admin, stats, or
"pgbouncer" entry, consistent with the empty `admin_users =` and
`stats_users =` lines in the merged configuration contract.

### Mandatory format rules

- The file is ASCII. No credential bytes outside `[\x20-\x7e\n]`.
- The role name is exactly the connector-generated branch role, quoted.
- The credential is the SCRAM-SHA-256 verifier produced by hashing the
  password locally. The cleartext password is never written to the memfd.
- The file ends with `\n`. No trailing material.
- Maximum size 4 KiB. Writes above this size raise
  `ConfigurationError("proxy auth file is too large")` without echoing the
  file contents.

### Build, write, and seal order

1. Open a new memfd named `oxidelift-proxy-auth` with `MFD_ALLOW_SEALING`.
2. Compute the SCRAM-SHA-256 verifier from the branch-role password using a
   library that accepts pre-hashed input, so the cleartext never crosses a
   subprocess boundary or persists in a Python string outside one scope.
3. Build the userlist line in a single `bytes` value whose lifetime is
   bounded by the `_sealed_auth_fd` helper and never returned.
4. Write the full bytes to the memfd. Reject partial writes.
5. Seek to zero.
6. Seal with `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`.
7. Verify the applied seal mask equals the requested mask.
8. Record the file descriptor number for `pass_fds`.
9. Reference the descriptor only through `/proc/self/fd/<n>` in the
   generated configuration.

If any step fails, `os.close()` the descriptor before re-raising. The error
message never contains the role name, the password, the verifier, or the
descriptor number.

## Generated configuration additions

The `[pgbouncer]` section of the merged configuration gains these lines at
step 5c and nowhere else:

```
auth_type = scram-sha-256
auth_file = /proc/self/fd/<AUTH_FD>
auth_user =
server_check_delay = 0
server_tls_sslmode = verify-full
server_tls_ca_file = /proc/self/fd/<CA_FD>
```

`auth_user =` stays empty so PgBouncer cannot try to look up a user from the
upstream server; only the branch role defined in the sealed userlist is
accepted.

`server_tls_ca_file` references a third sealed memfd that contains the
PEM-encoded trust anchor shipped with the connector. The CA bundle is
coordinator-held for the same reason as the auth file. No CA material
reaches the candidate.

## Candidate view

The candidate connects to PgBouncer over the private Unix socket exposed at
the fixed alias `/run/oxidelift-cow`. Its connection string is a literal
constant provided by the coordinator and contains no password:

```
postgresql:///shadow?host=/run/oxidelift-cow
```

PgBouncer accepts the candidate's SCRAM handshake against a second,
*candidate-facing* userlist. That userlist is a separate sealed memfd whose
password hash is generated per lifecycle run, exists for the duration of the
`RunningProxy`, and is destroyed when the lifecycle `stop()` runs. The
candidate never sees the hosted branch-role credential, never sees the
hosted URI, and never sees the hosted host, port or database name.

## Lifecycle

1. The `LocalProxyBackend.acquire()` call validates the executable and the
   upstream URI shape as merged. Credentials are not read here.
2. The `LocalProxyLifecycle.start()` call opens four sealed memfds in this
   order and no other: executable, configuration, hosted auth file,
   candidate auth file. If any open or seal fails, every earlier descriptor
   is closed before the error propagates.
3. `start()` passes exactly these descriptors in `pass_fds` and no others.
4. `wait_ready()` closes the configuration descriptor after the socket is
   present, as merged. The authentication descriptors stay open for the
   lifetime of the process.
5. `stop()` closes the authentication descriptors after terminating the
   process group, in reverse of the open order: candidate first, hosted
   second, CA third. Failure in any close is collected and the bounded
   cleanup error reports the number of failed stages.

## Verification required at step 5c

The live PostgreSQL + PgBouncer + Bubblewrap workflow must prove all of:

1. The candidate cannot authenticate with the hosted branch-role password.
2. The candidate can authenticate with its generated per-run password and
   with no other credential.
3. PgBouncer authenticates to upstream PostgreSQL with
   `server_tls_sslmode = verify-full` and the sealed CA memfd. Any wrong
   host, untrusted or expired certificate is refused with no connection
   established.
4. The hosted branch-role password never appears in:
   - the candidate environment,
   - the proxy process argv recorded under `/proc/<pid>/cmdline`,
   - the proxy process environ recorded under `/proc/<pid>/environ`,
   - PgBouncer log output captured for the test,
   - any signed receipt, canary plan, mismatch evidence or warning,
   - the released CI artifact.
5. `/proc/<pid>/fd/<AUTH_FD>` is readable only by the coordinator user.
6. After `stop()`, the memfd backing bytes are no longer mapped in any
   process and the socket is removed.
7. Partial startup, candidate crash, and administrative cancellation each
   produce the same cleanup result as a normal shutdown: no residual
   descriptor, socket, process, or map entry.

## Threat notes

- The private Unix socket inherits POSIX permissions from the coordinator
  directory. Any process in the candidate sandbox already has access to that
  socket; the per-run candidate password protects against candidate code
  that leaks the connection string into test output but cannot authenticate
  elsewhere.
- Bubblewrap retains `--unshare-net`. Even if the candidate obtains the
  hosted branch-role password, no network path exists to the hosted server
  from within the sandbox.
- The sealed memfd withstands `shrink`, `grow`, `write` and further seal
  operations. A compromised proxy process cannot overwrite its own
  authentication file to escalate.
- The verifier is SCRAM-SHA-256. PgBouncer 1.26.1 patches CVE-2026-107350,
  so a second StartupMessage on a non-existent database cannot bypass this
  check.

## Explicitly out of scope for step 5c

- Automatic rotation of the hosted branch-role password. The connector
  issues one branch role per branch and destroys both the role and the
  branch at teardown. Rotation is a future hardening item, not a correctness
  requirement.
- Hardware-backed secret storage. The sealed memfd is the trust boundary.
- Any mode where the candidate authenticates with the hosted credential.
  That mode is prohibited and must be enforced by the launch gate.
