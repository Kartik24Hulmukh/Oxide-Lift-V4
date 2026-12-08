# Phase 2 Linux eBPF collector

## Status and trust boundaries

The collector is an opt-in, metadata-only Phase 2 boundary. Its Rust code lives
in the separate top-level `collector/` Cargo workspace and is not part of
generated business logic. The workspace contains:

- `oxidelift-collector-abi`: the versioned, address-free binary event structure;
- `oxidelift-collector-ebpf`: an Aya ring-buffer boundary that accepts only
  validated metadata events and drops an event when the buffer is full; and
- `oxidelift-collector-controller`: a separate Aya userspace preflight process.

**No attachable eBPF program or verified object is shipped.** The current
workspace can be checked and tested on stable Rust, but this repository does
not yet reproducibly produce a kernel-loadable object with a reviewed hook and
the installed GitHub runner does not provide an attach proof. The controller
therefore refuses at `no_audited_attach_backend`; a successful build, fixture,
or capability check must not be interpreted as kernel collection. Do not
manufacture an object or override this refusal.

The planned hook is the stable `sock/inet_sock_set_state` tracepoint, because
its connection-state metadata can support family, transport, ports and process
correlation without copying packet contents. It does not by itself provide
reliable byte counts or direction for all traffic. The current eBPF crate
intentionally has no hook entry point until those fields can be provided by a
reviewed implementation and a reproducible object build. No tracepoint or
cgroup hook is attached today.

## Object trust anchor

The controller's SHA-256 check is a byte-identity check. It is only meaningful
once an approved digest has a named owner and a tamper-evident home. This
section defines that anchor before any attachable object may land, so the hash
check is not decorative.

**Who approves an object.** Only the OxideLift maintainer holding the release
signing key listed in `SECURITY.md` may approve a collector object. Approval
requires all of the following, recorded in the pull request that introduces the
digest:

1. an independent review of the eBPF source by someone who did not write it;
2. a reproducible BPF-target build, where two independent builders obtain the
   same object digest from the same source commit;
3. a successful load and attach integration run on an authorized test kernel,
   with the kernel release recorded; and
4. a measured overhead run showing the configured budget is respected.

**Where the expected digest lives.** The approved digest is published in a
signed `collector-object-approval/v1` evidence document, verified with the same
Ed25519 trusted-signer allowlist used by replay receipts and canary plans. The
document records the source commit, builder identities, object digest, target
kernel releases, measured overhead and approval timestamp. Operators pass the
digest to `--object-sha256` and verify the approval document separately with an
explicit `--trusted-key-id`. A digest pasted from a chat message, issue comment,
mirror or vendor email is not an approved digest.

**What a digest does not prove.** A matching digest proves only that the bytes
on disk are the bytes someone intended. It does not prove the object is safe,
that its author is trusted, that the verifier will accept it, or that its hook
respects the data boundary. Trust comes from the signed approval document and
the review it records, never from the hash alone. The controller therefore
verifies the digest *before* Aya parses the object, and still fails closed
afterwards because no audited attach backend is shipped.

**Revocation.** An approved digest is withdrawn by publishing a signed
revocation entry naming the digest and reason. Operators must treat an unknown,
revoked or unverifiable approval document as a refusal, not a warning. There is
no emergency override flag and none will be added; the recovery path for a bad
object is to stop the separately managed collector process, which never blocks
production traffic.

No object has been approved under this process. Until one is, every
`run` invocation is expected to terminate in a refusal.

## Exact data boundary

The v1 JSON fixture ABI permits exactly these fields:

| Field | Type/meaning |
|---|---|
| `schema` | `https://oxidelift.dev/schemas/ebpf-event/v1` |
| `monotonic_ns` | unsigned monotonic timestamp |
| `pid`, `tid` | unsigned process/thread identifiers |
| `cgroup_id` | unsigned cgroup identifier or `null` |
| `address_family` | `ipv4` or `ipv6`; never an address value |
| `transport` | `tcp` or `udp` |
| `local_port`, `remote_port` | unsigned ports |
| `byte_count` | unsigned packet/syscall byte count |
| `direction` | `ingress` or `egress` |
| `correlation_id` | opaque 128-bit identifier, lowercase hex |

Unknown fields, duplicate JSON keys, invalid enums, out-of-range values and
oversized records are rejected. The binary ABI uses the same metadata concept
with a fixed-size opaque correlation identifier.

The eBPF boundary must never read, copy, persist, log or export request/response
payload bytes, HTTP headers, TLS keys, socket buffers, file contents, command
lines, environment variables, credentials, IP address values or customer
identifiers. The present code has no hook capable of reading packet contents.
The userspace converter discards the correlation identifier, family, transport
and ports and writes only the existing `ShadowEvent` representation:

- `source="ebpf"` and the non-identifying route `/{opaque}`;
- method/status/content-type classes set to `UNKNOWN`;
- coarse byte-size buckets and a duration bucket; and
- value-free fingerprints of `None`.

No IP value, port, process/cgroup ID, correlation ID, raw event, packet or
fixture line is written to shadow JSONL or signed evidence.

## Capability matrix

| Environment/check | Result |
|---|---|
| Linux with readable `/proc/self/status`, root or effective `CAP_BPF`/`CAP_SYS_ADMIN`, readable `/sys/kernel/btf/vmlinux`, and resource headroom | `doctor` reports the host checks; this is not attach readiness |
| Linux without BTF | `doctor` reports `missing_btf`; `run` refuses |
| Linux without root or the listed effective capability | `doctor` reports `insufficient_privilege`; `run` refuses |
| macOS, Windows, or another non-Linux OS | `doctor` reports `unsupported_os`; `run` refuses |
| Missing, digest-mismatched, unreadable, invalid, or unapproved object | `run` refuses |
| Validated object and host checks pass, but no reviewed attach backend exists | userspace controller returns a refusal; it does not report capture success |

An eventual hook additionally needs a kernel with the required eBPF program,
tracepoint, and ring-buffer support. BTF is required by policy even when a
specific attachment API could work without it. The current `doctor` checks
Linux, effective privilege, BTF presence and the process RSS budget; it does
not claim to validate kernel configuration, verifier acceptance, hook
availability, or attachment.

Privilege detection is a pure function of the `/proc/self/status` body
(`privileged_from_status`), so the unprivileged, empty-`CapEff`, unparseable
and simulated non-Linux refusal paths are covered by deterministic unit tests
and cannot silently flip open during a refactor.

## Install, run, disable, and rollback

No installation, privilege escalation, package installation, sysctl change,
kernel mutation, or automatic service setup is performed. A developer can
check the host crates from the repository root:

```bash
cargo fmt --manifest-path collector/Cargo.toml --all -- --check
cargo test --locked --manifest-path collector/Cargo.toml --workspace
cargo check --locked --manifest-path collector/Cargo.toml --workspace
cargo clippy --locked --manifest-path collector/Cargo.toml --workspace --all-targets -- -D warnings
```

Read-only diagnostics:

```bash
oxidelift shadow collector doctor
oxidelift shadow collector doctor \
  --evidence-out collector-capabilities.json \
  --signing-key .oxidelift/signing-key.pem
```

`doctor` reports `environment_ready` separately from
`attach_backend_available`; the latter remains false because no audited
attachable backend is shipped. Passing host checks does not mean collection is
ready or that a kernel hook can attach.

`run` is disabled unless `--enable` is supplied, requires signed evidence
arguments, and requires explicit paths and a lowercase SHA-256 digest for both
the separate collector binary and an externally built object:

```bash
oxidelift shadow collector run \
  --enable \
  --binary /absolute/path/to/oxidelift-collector \
  --binary-sha256 "REPLACE_WITH_APPROVED_64_HEX_BINARY_DIGEST" \
  --object /absolute/path/to/reviewed-collector.o \
  --object-sha256 "REPLACE_WITH_APPROVED_64_HEX_OBJECT_DIGEST" \
  --evidence-out collector-refusal.json \
  --signing-key .oxidelift/signing-key.pem
```

There is currently no approved object, so this command must refuse. The digest
passed here must come from a signed approval document as defined in **Object
trust anchor**. Arguments are passed directly to the binary without a shell.
The CLI does not install or elevate privileges. The documented CLI entry point
is not a workaround for the controller's attach refusal.

Deterministic cross-platform fixture conversion does not need privileges:

```bash
oxidelift shadow collector ingest-fixture \
  collector/fixtures/metadata.jsonl \
  --output collector-events.jsonl
```

Fixture timestamps are fixed for reproducibility. The output reports non-zero
measured processing nanoseconds when work occurs and explicitly sets
`kernel_attach_tested=false`. **Fixture mode is not a kernel proof, attach test,
production readiness check, or overhead measurement.**

To disable collection, do not pass `--enable`; no collector is started by
default. Roll back by stopping the separately managed process, removing its
local object and generated event/evidence files under the operator's retention
policy, and reverting the local configuration. The current implementation
does not attach a hook or persist collector-owned files beyond requested
evidence/output paths.

## Resource policy and failure semantics

Defaults are at or stricter than Phase 2 policy:

| Limit | Default | Failure response |
|---|---:|---|
| queued events | 1,000 | drop and increment a bounded local spool counter |
| event size | 1 MiB | reject/drop before conversion |
| held event bytes | 256 MiB | drop and increment the queue-full counter |
| collector RSS | 256 MiB | refuse enablement or stop collector work |
| measured CPU overhead | 2% | refuse/stop collector work above budget |

The 2% CPU budget is an enforced configuration ceiling, not a comment: the
controller refuses a configured `--max-overhead-pct` above the policy value,
refuses a non-finite or non-positive value, and caps even the explicit
`--allow-looser-limits` opt-in at a bounded maximum. Those branches have
regression tests.

Limits may be increased only with `--allow-looser-limits`; increases have
bounded ceilings and the opt-in is included in signed run/doctor evidence or
the fixture summary. The production request path is not a dependency of this
collector. Capability failure, insufficient privilege, missing BTF, invalid
schema, a digest mismatch, load/attachment failure, ring-buffer saturation,
resource exhaustion, timeout, or shutdown must drop only collector work. No
retry or privilege escalation is allowed. The collector does not block or
fail a production request.

The current connector reports no measured production overhead because no hook
runs. Fixture processing reports measured work nanoseconds, not a production
CPU percentage. Neither result is represented as zero-overhead evidence.

## Evidence

The signed schema is
`https://oxidelift.dev/schemas/ebpf-collector-evidence/v1`. It contains a
disposition, bounded reason code, booleans for Linux/privilege/BTF/resources/
object/binary checks, kernel release, resource limits including
`looser_limits_opt_in`, optional object and binary SHA-256 digests, and
optional measured overhead. Ring-buffer saturation and invalid ABI events
update a saturating local 32-bit drop counter in the Aya boundary.
It contains no addresses, ports, payloads, local paths, command arguments or
customer data. Evidence is signed at the existing Ed25519 boundary. Verify
with an explicit trusted signer:

```bash
oxidelift shadow collector verify-evidence collector-refusal.json \
  --trusted-key-id "sha256:REPLACE_WITH_64_HEX_TRUSTED_KEY_ID"
```

An embedded public key alone does not establish a trusted signer. The verifier
rejects malformed schemas and requires a trusted key ID.

## Threat and privacy model

The privileged kernel boundary is treated as high risk. The only approved
source is fixed kernel metadata; no user pointer or packet buffer is an input.
An attacker-controlled fixture is untrusted JSON and is bounded, strictly
validated, rejected on duplicate/unknown fields, and transformed before
persistence. The userspace controller verifies a caller-supplied digest before
Aya parses the object, then fails closed because it has no audited attach
backend. A digest proves byte identity only, not signer trust or safety.

Residual risks include kernel/verifier behavior, malicious local root, the
eventual hook's metadata semantics, inaccurate byte/direction correlation,
CPU accounting, and externally built object provenance. Do not enable a
production hook until those risks are addressed by an independently reviewed
object, reproducible BPF-target build, successful integration test on an
authorized kernel, and signed trusted evidence under the **Object trust
anchor** process. No phase 3 compiler, C/C++ migration, ABI extraction, REA,
R2C2, TLS key extraction, canary execution or traffic shifting is part of this
increment.
