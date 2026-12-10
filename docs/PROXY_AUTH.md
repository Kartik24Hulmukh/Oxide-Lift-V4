# Coordinator-held upstream credential for the local proxy

Status: design, 2026-12-10. Implementation gated behind issue #121 step 5c. No
code or production configuration changes with this document; the launch gate
in `src/oxidelift/shadow/proxy_backend.py` remains fail-closed.

## Problem

The coordinator-owned local PostgreSQL proxy (contract in
`docs/COW_LOCAL_PROXY.md`) brokers candidate traffic from a private Unix socket
to a hosted PostgreSQL branch created by a copy-on-write provider. The provider
returns a branch-role username and password. PgBouncer needs that credential to
log in upstream, but it must never reach:

- the candidate process, its environment or the Bubblewrap sandbox;
- PgBouncer's argv or ordinary environment;
- any file on any filesystem;
- any stored evidence, log, receipt, warning or error message.

## Two credentials, two descriptors

There are two separate authentication legs and they must not share material.

| Leg | Who authenticates | Credential | Where it lives |
|---|---|---|---|
| Upstream | PgBouncer to the hosted server | Hosted branch-role password | `[databases]` entry inside the sealed configuration memfd |
| Candidate | Candidate to PgBouncer | Per-run random password | SCRAM-SHA-256 verifier in a sealed `auth_file` memfd |

A SCRAM verifier alone cannot be used by PgBouncer to log in upstream with a
different credential from the one the client presented, so the hosted
credential is supplied as an explicit per-database `user=` / `password=`
override. The candidate never presents, receives or derives it.

## Upstream leg: sealed configuration memfd

The merged `_build_ini` gains credential fields only at step 5c:

```
[databases]
oxidelift_shadow = host=<host> port=<port> dbname=<db> user=<branch_role> password=<branch_password>
```

Rules:

- The role and password come from the connector's in-memory create response,
  never from `ProxyLease.connection_uri`, environment variables or disk.
- Both values must match a strict grammar before formatting. The role must
  match `^[a-z_][a-z0-9_]{0,62}$`. The password must be printable ASCII with
  no whitespace, quote, `=`, `\` or `#`, at most 256 bytes. Anything else is
  refused with a fixed, value-free message. This blocks injection of extra
  `[databases]` parameters, the same reasoning as the merged host and dbname
  grammar.
- The configuration bytes are built inside one helper scope, written to the
  memfd, sealed, and the Python `bytes` reference dropped. Python cannot
  guarantee zeroisation, so the coordinator process must be treated as
  holding the secret for its lifetime; this is already true for the
  connector.
- `wait_ready()` already closes the coordinator's copy of the configuration
  descriptor once the socket exists. The step 5c proof must show whether
  PgBouncer 1.26.1 re-reads the configuration on `SIGHUP`; if it does, the
  lifecycle must never send `SIGHUP`, and a test must assert that.

## Candidate leg: sealed auth_file memfd

```
"oxidelift_candidate" "SCRAM-SHA-256$<iterations>:<salt>$<stored_key>:<server_key>"
```

- One entry only. No admin, stats or upstream role, consistent with the
  empty `admin_users =` and `stats_users =` lines already merged.
- The password is 32 random bytes from `secrets.token_urlsafe`, generated per
  lifecycle run and never persisted. Only its verifier is written.
- Maximum 4 KiB, ASCII, single trailing newline.
- Opened with `MFD_ALLOW_SEALING`, fully written, sought to zero, sealed with
  `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`, seal mask
  verified, then referenced as `auth_file = /proc/self/fd/<n>`.

The candidate receives exactly two values: the fixed socket alias already
merged, and this per-run password through a single variable
(`OXIDELIFT_COW_PASSWORD`). The candidate-endpoint guard and
`candidate_environment()` must be extended to allow that one name and nothing
else. The per-run password is useless outside the sandbox: Bubblewrap keeps
`--unshare-net`, the socket is private, and the password dies with the run.

## Upstream TLS

```
server_tls_sslmode = verify-full
server_tls_ca_file = /proc/self/fd/<ca_fd>
```

The CA bundle is a third sealed memfd shipped with the connector. No CA path
is read from the host at run time.

## Descriptor order

`start()` opens, in order: executable (once #134's capability work lands),
configuration, candidate auth file, CA bundle. Any failure closes every earlier
descriptor before re-raising. `pass_fds` lists exactly these descriptors.
`stop()` terminates the process group first, then closes descriptors in reverse
order, collecting failures into the existing bounded cleanup error.

## What the step 5c live proof must show

1. The candidate authenticates with its per-run password and with nothing else.
2. The candidate cannot authenticate as the upstream branch role.
3. Upstream TLS refuses wrong-host, untrusted and expired certificates.
4. The upstream password marker is absent from the candidate environment,
   `/proc/<pid>/cmdline` and `/proc/<pid>/environ` of the proxy, captured proxy
   output, every signed receipt, canary plan, mismatch evidence and warning,
   and the uploaded CI artifact.
5. Role or password values outside the grammar are refused before any
   descriptor is opened, with a message that echoes neither.
6. The lifecycle never sends `SIGHUP`.
7. Success, failure, timeout, cancellation and partial startup all end with no
   process, descriptor or socket remaining.

## To verify against PgBouncer 1.26.1 before code

These are behaviours this design relies on and that must be confirmed in the
live proof, not assumed:

- per-database `user=` / `password=` overrides authenticate upstream
  independently of the client credential;
- `auth_file` and `server_tls_ca_file` accept a `/proc/self/fd/<n>` path;
- the configuration is read once at startup and only re-read on `SIGHUP`
  or `RELOAD`.

If any of these fails, the design must be revised before hosted providers move
beyond `contract-only`.

## Out of scope

- Rotation of the hosted branch-role password. Each branch gets its own role,
  destroyed with the branch.
- Hardware-backed secret storage.
- Any mode where the candidate holds the hosted credential. Prohibited.
