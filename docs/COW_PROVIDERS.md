# Copy-on-write database provider contract

## Why this document exists

`docs/PHASE2_SCOPE.md` build order step 3 permits provider-specific connectors
**only after their credentials and endpoint scopes are documented**. This file
is that prerequisite. Until a provider has an annex here *and* its registry
status is flipped to `connector-approved` in a reviewed commit,
`oxidelift.shadow.provider_policy.ensure_connector_permitted()` refuses it and
no connector may be written.

This document describes a contract. It is not a claim that a hosted connector
exists. At the time of writing, the only implemented provider is
`LocalCowProvider`, a filesystem copy used for tests and offline development.

## The lifecycle every provider must satisfy

1. **Create** an isolated branch from a named source, with a bounded
   time-to-live. The branch is a copy-on-write child; it must not be the
   production database and must not accept production traffic.
2. **Expose** a connection endpoint to the replay coordinator only.
3. **Replay** reference and candidate handlers. The candidate process is
   network-isolated and never receives provider credentials, the endpoint, or
   any environment variable that could reconstruct them.
4. **Destroy** the branch. A destroy attempt is made on success, on failure and
   on cancellation. A failed destroy is an operational alarm, never a silent
   pass.
5. **Record** structural evidence only. Branch identifiers, endpoints, hostnames
   and credentials are not written to receipts, logs or discrepancy stores.

Step 3 is the load-bearing one. OxideLift's threat model assumes candidate code
may be wrong, and a wrong candidate holding production-adjacent credentials is
the failure that ends a company. The coordinator holds credentials; the
candidate holds none.

## Least-privilege principal

Each provider annex names the exact operations a connector needs. The principal
used by OxideLift must:

- be dedicated to OxideLift and used for nothing else;
- be scoped to a single non-production project, account or cluster;
- hold the required operations and nothing broader;
- explicitly lack the ability to delete, modify, snapshot-restore over, or
  change the retention of the **source** database; and
- be rotatable without a code change.

A connector that needs an operation not listed in its annex is a scope change
and requires a reviewed update to this document first.

## Credential custody

- Credentials are read from the environment or an operator-supplied secret file
  by the coordinator process only.
- Credentials are never passed as command-line arguments, because arguments are
  visible in the process table.
- Credentials are never written to evidence, refusals, canary plans, debug logs
  or discrepancy clusters.
- `candidate_environment()` removes credential-shaped variables before a
  candidate or replay process is spawned. This is enforced by test, not by
  convention.
- CI must use a non-production project and a short-lived credential.

## Branch lifetime and cleanup

| Rule | Value |
|---|---|
| Default branch TTL | 3600 seconds |
| Maximum branch TTL | per-annex, never unbounded |
| Destroy attempts | on success, failure and cancellation |
| Orphan sweep | a connector must be able to list and destroy its own expired branches by naming prefix |
| Naming prefix | `oxidelift-shadow-` followed by an opaque identifier |

A branch that cannot be destroyed must surface a loud, non-zero result. Silent
leakage of CoW branches is both a cost problem and a data-exposure problem.

## Evidence boundary

Persisted shadow evidence may record: the provider name, whether a branch was
created, whether a destroy succeeded, the branch TTL, and timing buckets. It
may **not** record the branch identifier, endpoint host, port, database name,
user, region, account identifier, project identifier or any credential.

## Provider annexes

### Annex A: local filesystem (implemented)

| Property | Value |
|---|---|
| Registry name | `local` |
| Status | implemented and used in tests |
| Credentials | none |
| Network | none |
| Operations | create a directory copy, destroy a directory copy |
| Maximum TTL | 3600 seconds |

The local provider exists so the lifecycle, cleanup and negative paths can be
tested deterministically and offline. It is not a database and must not be
presented as production CoW capability.

### Annex B: Neon (contract only, not implemented)

| Property | Value |
|---|---|
| Registry name | `neon` |
| Status | **contract-only**; connector refused |
| Credential variable | `OXIDELIFT_NEON_API_KEY` |
| Transport | HTTPS to the vendor API, from the coordinator only |
| Maximum TTL | 3600 seconds |

Required operations, stated as intent:

- create a branch from a named source branch within one project;
- read that branch's connection endpoint;
- delete that branch.

Forbidden operations, which the principal must not hold:

- delete or modify the parent/production branch;
- create, delete or transfer projects;
- manage organisation members, billing or API keys;
- read or export data outside the created branch.

**Maintainer-verify before approval.** The exact API paths, key scoping model
(organisation versus project scope), rate limits, branch-deletion semantics for
a branch that still has an active endpoint, and the minimum role that satisfies
the operation list above must be confirmed against current vendor documentation
and recorded here, with the documentation retrieval date. These were not
verifiable at authoring time and must not be guessed. Until they are recorded,
this annex is incomplete and the connector stays refused.

### Annex C: Amazon Aurora PostgreSQL (contract only, not implemented)

| Property | Value |
|---|---|
| Registry name | `aurora` |
| Status | **contract-only**; connector refused |
| Credential variables | standard AWS credential chain, assumed-role preferred |
| Transport | HTTPS to the RDS API, from the coordinator only |
| Maximum TTL | 7200 seconds |

Aurora's native copy-on-write mechanism is volume cloning: a clone initially
shares data pages with the source cluster and allocates storage only as pages
diverge, which is why it is fast and space-efficient compared with restoring a
snapshot. Verified constraints that directly shape the connector design:

- a maximum of 15 copy-on-write clones may be created from one source cluster;
  the next clone from that source becomes a full copy, which is slow and
  expensive. A connector must therefore cap concurrent clones and refuse rather
  than silently fall back to a full copy.
- a clone cannot be created in a different AWS Region from the source.
- a clone cannot be created from a cluster with no DB instances.
- when a clone is created in a different VPC, the subnets must map to the same
  Availability Zones.
- deleting the source volume does not corrupt clones, but it redistributes page
  ownership and can increase the clones' storage billing.

Source: AWS, *Cloning a volume for an Amazon Aurora DB cluster*, retrieved
2026-12-08.

Required operations, stated as intent: create a clone of a named source
cluster, create the single DB instance the clone needs, describe the clone to
obtain its endpoint and readiness, and delete the clone cluster and instance.

Forbidden operations, which the principal must not hold: delete or modify the
source cluster, alter source backup retention, share or copy snapshots to other
accounts, or act on any cluster outside the OxideLift naming prefix.

**Maintainer-verify before approval.** The exact IAM action list, the resource
ARN conditions and tag conditions that restrict the principal to the OxideLift
naming prefix, the clone readiness-polling behaviour, and the deletion order
that avoids orphaned instances must be confirmed and recorded here with their
retrieval date. Until then this annex is incomplete and the connector stays
refused.

## Approval checklist

A provider moves from `contract-only` to `connector-approved` only when all of
these are true and linked in the approving pull request:

1. the annex has no outstanding maintainer-verify item;
2. the least-privilege policy document for the principal is recorded;
3. a cleanup test proves destroy-on-success, destroy-on-failure and
   destroy-on-cancellation against the provider's own test double;
4. a test proves the candidate process environment contains no credential;
5. a test proves no branch identifier or endpoint reaches persisted evidence;
6. a concurrency cap and an orphan sweep exist; and
7. the registry status change is in the same reviewed commit as the connector.

No provider has completed this checklist.
