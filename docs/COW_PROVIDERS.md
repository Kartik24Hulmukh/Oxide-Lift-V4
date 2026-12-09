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
   any environment variable that could reconstruct them. A credential-free
   hosted PostgreSQL URI still discloses host, port, database and topology, so
   it is **not** safe to pass to candidate code. Until the coordinator-owned
   local proxy in issue #111 exists, `ensure_endpoint_safe` refuses every
   non-`local` provider endpoint before a candidate process is launched; only
   the local filesystem provider may expose its directory path through
   `OXIDELIFT_COW_ENDPOINT`.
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
- `ensure_endpoint_safe()` refuses every non-`local` provider endpoint at the
  candidate boundary until the coordinator-owned local proxy (issue #111) is
  built, so no hosted connection string can reach candidate code even by
  mistake.
- CI must use a non-production project and a short-lived credential.

## Candidate endpoint exposure (issue #111)

The generic CoW helper `cow.with_branch` passes `CowBranch.endpoint` to the
candidate as the single variable `OXIDELIFT_COW_ENDPOINT`. For the `local`
provider that value is a directory path, which is safe. For any hosted provider
the value would be a PostgreSQL URI that, even with credentials stripped, still
hands the candidate a reachable production-adjacent host, port and database.

The current boundary is fail-closed: only `local` may expose an endpoint. Two
exits unblock hosted providers, and both must be enforced in code and tests:

1. **Refuse hosted endpoints at the boundary (in force today).**
   `ensure_endpoint_safe` raises for any non-`local` provider before the
   candidate runs. Simple and safe; blocks hosted stateful replay until option
   2 lands.
2. **Coordinator-owned local proxy.** The coordinator connects to the hosted
   branch and exposes only a loopback or Unix-socket endpoint inside the
   sandbox; the hosted URI never leaves the coordinator. This matches the
   allowlisted local database proxy exception in `docs/PHASE2_SCOPE.md`, which
   must then be recorded in evidence and covered by cleanup tests.

Until option 2 ships, `neon` and `aurora` carry an explicit open verification
item for this and remain `contract-only`.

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

### Annex B: Neon (verification recorded, connector still refused)

| Property | Value |
|---|---|
| Registry name | `neon` |
| Status | **contract-only**; connector refused pending the approval checklist |
| Credential variable | `OXIDELIFT_NEON_API_KEY` |
| Required key type | project-scoped API key for exactly one non-production project |
| Transport | HTTPS to `https://console.neon.tech/api/v2` from the coordinator only |
| Maximum TTL | 3600 seconds |
| Maximum concurrent branches | 8 |
| Branch prefix | `oxidelift-shadow-` |

Verified against Neon documentation on 2026-12-09:

- Neon supports project-scoped API keys. They have Editor access on one project,
  cannot create projects, cannot perform organisation operations, and stop
  working if the project leaves the organisation.
- Branch creation is `POST /projects/{project_id}/branches`. The request may
  include `expires_at` as an RFC 3339 timestamp. Expiration has no implicit API
  default, must be in the future, and may be at most 30 days away. OxideLift's
  stricter local maximum remains 3600 seconds.
- Connection retrieval is
  `GET /projects/{project_id}/connection_uri?branch_id=...&database_name=...&role_name=...`.
  The returned URI is coordinator-secret material and must never be stored in a
  `CowBranch`, receipt, refusal, log or candidate environment.
- Branch deletion is `DELETE /projects/{project_id}/branches/{branch_id}`.
- Neon warns that POST, PATCH, DELETE and PUT are not generally safe to retry
  after ambiguous network failures. The connector must not automatically retry
  create or delete requests. An ambiguous mutation result requires explicit
  reconciliation by listing or retrieving branches inside the configured
  project and matching the OxideLift prefix; it must never issue a second
  mutation blindly.
- Automatic expiration is a second cleanup layer, not a substitute for the
  coordinator's destroy attempt. A branch reaching `expires_at` is deleted by
  Neon. Expiring branches cannot be protected, used as default branches, or
  become parents of child branches.
- Neon API keys remain valid until deliberately revoked. Rotation is manual:
  create the replacement, update the protected secret, then revoke the old key.
  If exposure is suspected, revoke the compromised key first.

Official sources:

- <https://neon.com/docs/manage/api-keys>
- <https://neon.com/docs/guides/branch-expiration>
- <https://api-docs.neon.tech/reference/createprojectbranch>
- <https://api-docs.neon.tech/reference/getconnectionuri>
- <https://api-docs.neon.tech/reference/deleteprojectbranch>

Required operations:

- create a branch from the configured parent branch in the configured project;
- retrieve the created branch's connection URI for the coordinator;
- retrieve/list that project’s branches only for mutation reconciliation and
  orphan sweeping; and
- delete the exact created branch.

Forbidden operations:

- use a personal or organisation-wide key when a project-scoped key is
  available;
- delete or modify the parent/production branch;
- create, delete or transfer projects;
- manage organisation members, billing or API keys;
- read or export data outside the created branch;
- follow redirects to an unapproved API or endpoint host; or
- automatically retry a create or delete request after an ambiguous result.

Approval remains blocked until the connector implementation proves every item
in the approval checklist below, including the coordinator-owned local proxy
from issue #111, an orphan sweep, concurrency cap, candidate-environment
credential stripping and zero identifier/endpoint persistence. The contract
verification recorded here does **not** change the registry status and does not
make the connector usable.

### Annex C: Amazon Aurora PostgreSQL (verification recorded, connector still refused)

| Property | Value |
|---|---|
| Registry name | `aurora` |
| Status | **contract-only**; connector refused pending the approval checklist |
| Credential variables | standard AWS credential chain, assumed-role strongly preferred |
| Transport | HTTPS to the RDS API, from the coordinator only |
| Maximum TTL | 7200 seconds |
| Maximum concurrent clones | 8 (hard ceiling 15, see below) |
| Resource prefix | `oxidelift-shadow-` |

Aurora's native copy-on-write mechanism is volume cloning: a clone initially
shares data pages with the source cluster and allocates storage only as pages
diverge, which is why it is fast and space-efficient compared with restoring a
snapshot. Verified constraints that directly shape the connector design
(AWS, *Cloning a volume for an Amazon Aurora DB cluster*, retrieved 2026-12-09):

- a maximum of 15 copy-on-write clones may be created from one source cluster;
  the next clone from that source becomes a full copy, which is slow and
  expensive. The connector caps concurrent clones at 8 and refuses rather than
  silently fall back to a full copy.
- a clone cannot be created in a different AWS Region from the source.
- a clone cannot be created from a cluster with no DB instances.
- when a clone is created in a different VPC, the subnets must map to the same
  Availability Zones.
- deleting the source volume does not corrupt clones, but it redistributes page
  ownership and can increase the clones' storage billing.

**Maintainer-verify items, now resolved (retrieved 2026-12-09).**

*Exact IAM action list.* Confirmed against the AWS Service Authorization
Reference, *Actions, resources, and condition keys for Amazon RDS*. The clone is
created with `rds:RestoreDBClusterToPointInTime` with `RestoreType` set to
`copy-on-write` and `SourceDBClusterIdentifier` naming the source; this is the
documented copy-on-write path in `RestoreDBClusterToPointInTime`. The principal
needs exactly:

- `rds:RestoreDBClusterToPointInTime` — create the clone cluster from the source.
- `rds:CreateDBInstance` — create the single instance the clone cluster needs to
  expose an endpoint (a clustered Aurora volume without an instance has no
  connectable endpoint).
- `rds:DescribeDBClusters` and `rds:DescribeDBInstances` — poll readiness and
  read the endpoint; `DescribeDBClusters` also supports the `clone-group-id`
  filter used for orphan reconciliation.
- `rds:DeleteDBInstance` — delete the clone instance.
- `rds:DeleteDBCluster` — delete the clone cluster.
- `rds:AddTagsToResource` — tag the clone at creation so the tag-condition scope
  below is enforceable (RDS supports tag-on-create for `cluster` and `db`
  resources).

Forbidden, and the principal must not hold them: `rds:DeleteDBCluster` or
`rds:ModifyDBCluster` on the source, `rds:ModifyDBCluster` of backup retention,
`rds:CopyDBClusterSnapshot` / `rds:ModifyDBClusterSnapshotAttribute` (snapshot
sharing), and any action on a resource outside the OxideLift prefix.

*Resource ARN and tag conditions.* The policy is scoped two ways at once. Create
actions are gated by a request-tag condition so a clone can only be created when
it is tagged as OxideLift-owned:

```json
{
  "Effect": "Allow",
  "Action": [
    "rds:RestoreDBClusterToPointInTime",
    "rds:CreateDBInstance",
    "rds:AddTagsToResource"
  ],
  "Resource": [
    "arn:aws:rds:*:ACCOUNT:cluster:oxidelift-shadow-*",
    "arn:aws:rds:*:ACCOUNT:db:oxidelift-shadow-*"
  ],
  "Condition": {
    "StringEquals": { "aws:RequestTag/oxidelift-owned": "true" },
    "ForAllValues:StringEquals": { "aws:TagKeys": ["oxidelift-owned"] }
  }
}
```

The source cluster is referenced read-only for the restore and is named
explicitly, never by wildcard:

```json
{
  "Effect": "Allow",
  "Action": "rds:RestoreDBClusterToPointInTime",
  "Resource": "arn:aws:rds:REGION:ACCOUNT:cluster:SOURCE-CLUSTER-ID"
}
```

Delete actions are gated by a resource-tag condition, so the principal can only
delete resources already tagged OxideLift-owned and matching the prefix:

```json
{
  "Effect": "Allow",
  "Action": ["rds:DeleteDBInstance", "rds:DeleteDBCluster"],
  "Resource": [
    "arn:aws:rds:*:ACCOUNT:cluster:oxidelift-shadow-*",
    "arn:aws:rds:*:ACCOUNT:db:oxidelift-shadow-*"
  ],
  "Condition": {
    "StringEquals": { "aws:ResourceTag/oxidelift-owned": "true" }
  }
}
```

An explicit `Deny` on `rds:DeleteDBCluster`, `rds:ModifyDBCluster` and
`rds:DeleteDBInstance` for the source cluster ARN is added so no later policy
widening can reach the source.

*Clone readiness-polling behaviour.* `RestoreDBClusterToPointInTime` returns a
`DBCluster` whose `Status` is `creating`; `CreateDBInstance` returns a
`DBInstance` whose `DBInstanceStatus` is `creating`. The coordinator polls
`DescribeDBInstances` until the instance reaches `available` and an `Endpoint`
with an `Address` and `Port` is present, bounded by the 7200 second TTL. Any
terminal state other than `available` (for example `failed`,
`incompatible-restore`, `incompatible-network`) is a refusal and triggers the
deletion path. The endpoint `Address` is coordinator-secret material and is
never written to a `CowBranch`, receipt, refusal, log or candidate environment.

*Deletion order that avoids orphans.* Confirmed against `DeleteDBCluster`: the
cluster can be deleted together with its instances by calling
`DeleteDBCluster` with `DeleteDBInstances=true` and `SkipFinalSnapshot=true`,
provided deletion protection is off and no member instance is in a transitional
state. OxideLift uses the explicit two-step order for determinism and
retryability: first `DeleteDBInstance` with `SkipFinalSnapshot=true` on the
clone instance, poll until it is gone, then `DeleteDBCluster` with
`SkipFinalSnapshot=true` on the clone cluster. A failed destroy surfaces a loud
non-zero result and the clone is reconciled through the orphan sweep, which
lists clone-group members by the `oxidelift-shadow-` prefix and the
`oxidelift-owned` tag. The connector never issues a blind second mutation after
an ambiguous failure; it re-describes first.

Official sources:

- <https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBClusterToPointInTime.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBInstance.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBCluster.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Managing.Clone.html>

Approval remains blocked until the connector implementation proves every item in
the approval checklist below, including the coordinator-owned local proxy from
issue #111. The contract verification recorded here does **not** change the
registry status and does not make the connector usable.

## Approval checklist

A provider moves from `contract-only` to `connector-approved` only when all of
these are true and linked in the approving pull request:

1. the annex has no outstanding maintainer-verify item;
2. the least-privilege policy document for the principal is recorded;
3. a cleanup test proves destroy-on-success, destroy-on-failure and
   destroy-on-cancellation against the provider's own test double;
4. a test proves the candidate process environment contains no credential;
5. a test proves no branch identifier or endpoint reaches persisted evidence;
6. a concurrency cap and an orphan sweep exist;
7. the hosted endpoint never reaches candidate code: a coordinator-owned local
   proxy exposes only a loopback/Unix-socket endpoint inside the sandbox and a
   test proves no hosted endpoint string appears in the candidate environment,
   argv, stdin, files or logs (issue #111); and
8. the registry status change is in the same reviewed commit as the connector.

No hosted provider has completed this checklist.
