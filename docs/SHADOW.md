# Phase 2 Shadow Operations Guide

Phase 2 adds passive traffic understanding and hermetic replay. It does not add
production traffic control. Every promotion decision still needs a human.

## Capture paths

Two offline adapters ship today. They need no privileged component, so they are
the recommended first integration:

| Adapter | Input | Command |
|---|---|---|
| OpenTelemetry | OTLP/JSON trace export | `oxidelift shadow ingest trace.json --kind otel` |
| HAR | HAR 1.2 capture | `oxidelift shadow ingest capture.har --kind har` |

A Linux eBPF collector is in scope for a later Phase 2 increment. It is not
implemented yet, because the user-space contracts, drop semantics, privacy
transforms and replay path had to be proven first.

## What is stored

Ingestion writes shadow events, never payloads. Each event contains:

- a normalised route such as `/v1/users/{int}`
- an HTTP method from a fixed allowlist
- a status class such as `2xx`
- content-type classes such as `json` or `binary`
- power-of-two size buckets and duration buckets
- `sha256:` fingerprints over payload structure

Field names matching credentials, tokens, e-mail addresses, phone numbers,
addresses, names or payment identifiers collapse to a type marker with no
length information, so two different secrets produce the same fingerprint.

## Resource policy

Shadow handling is bounded and fail open:

| Limit | Default | Behaviour on breach |
|---|---|---|
| Queued events | 1,000 | drop, count `dropped_queue_full` |
| Bytes per event | 1 MiB | drop, count `dropped_too_large` |
| Total held bytes | 256 MiB | drop, count `dropped_queue_full` |
| Collector overhead | 2% | `within_budget()` returns False |

The spool never raises into the caller. Measured overhead is reported; it is
never described as zero.

## Replay

```bash
oxidelift shadow replay \
  --reference-source examples/shadow/reference_handler.py \
  --reference-symbol handle \
  --candidate-source examples/shadow/candidate_handler.py \
  --candidate-symbol handle \
  --cases examples/shadow/cases.jsonl \
  --sandbox required \
  --receipt-out receipt.json \
  --refusal-out refusal.json \
  --signing-key .oxidelift/signing-key.pem
```

Replay requires 100% observed parity. Anything less writes a signed refusal and
exits with code 5. A signed replay receipt is written only when the sandbox is
effectively isolated. It records source SHA-256 digests, the case-input digest,
symbols, exact case/pass counts and isolation evidence; it never contains raw
request or response values.

Verify a replay receipt against an explicit signer allowlist. Source binding is
optional, but if requested all three local artifacts are required:

```bash
oxidelift shadow receipt verify receipt.json \
  --trusted-key-id sha256:<64 hex> \
  --require-trusted \
  --reference-source examples/shadow/reference_handler.py \
  --candidate-source examples/shadow/candidate_handler.py \
  --cases examples/shadow/cases.jsonl
```

Signature validity, signer trust and source/case binding are reported
independently. Without `--require-trusted`, signature-only verification is
available for local diagnostics and is not trusted evidence.

## Discrepancy evidence

Mismatches are grouped into clusters by mismatch class and structural shape.
A cluster records the class, the count, the first case index and request
fingerprints. It never records a request or response value.

Mismatch classes: `outcome-kind`, `exception-type`, `exception-message`,
`exception-shape`, `response-type`, `response-value`.

## Stateful replay

`oxidelift.shadow.cow` defines the provider boundary and the deterministic
`LocalCowProvider` for tests and offline development. It copies a source
directory under a configured branch root, exposes only the local branch path,
and rejects unsafe source paths and escaping symlinks. `managed_branch`
attempts destruction on success, on failure and on cancellation, and raises
`CowCleanupError` when cleanup fails on an otherwise clean run. Candidate code
receives only a local endpoint variable, never provider credentials.

The opt-in PostgreSQL proof runs with a local PostgreSQL 16.6 service:

```bash
OXIDELIFT_TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5432/oxidelift_test \
  bash scripts/run_stateful_replay_e2e.sh
```

Fixtures in `tests/examples/postgres/` contain only synthetic values. The test
coordinator uses the admin connection to create a randomly named
`oxidelift_test_` schema and a `NOLOGIN`, non-admin role, installs the schema
and seed, then grants the role only schema usage plus table select/update. The
coordinator applies ordered account updates using `SET ROLE` and projects the
resulting operation snapshots into the existing replay API. The reference and
candidate handlers receive only those snapshots. Both still execute in
`--sandbox required`; candidate code receives neither a database connection
nor admin/provider credentials. The coordinator connection is not forwarded
to either replay worker. Random identifiers are strictly validated before
being interpolated into cleanup SQL. Success, handler failure, timeout,
cancellation, and partial setup all verify that the disposable schema and
role are gone.

This is a coordinator/test-double proof of database-derived state projection,
parity, isolation, value-free signed evidence, and resource cleanup. It does
not prove direct database access from a handler, a PostgreSQL CoW connector,
provider credentials, production-scale transaction semantics, or a local
database proxy. No raw database URL, SQL result, marker value, or replay
payload is written to a receipt or E2E log; failure output from the E2E
entrypoint is suppressed.

## Canary plans

```bash
oxidelift shadow canary plan \
  --receipt receipt.json \
  --trusted-key-id sha256:<64 hex> \
  --signing-key .oxidelift/signing-key.pem \
  --output plan.json
```

Canary planning accepts either a Phase 1 verification receipt or a Phase 2
replay receipt. For Phase 2, the candidate symbol becomes the plan target. Add
`--reference-source`, `--candidate-source` and `--cases` together to bind the
receipt to those local artifacts before a plan is written. The plan is inert.
It sets `automatic_execution: false` and an unapproved approval block, and
verification rejects any plan that claims otherwise. The default progression
is 1%, 5%, 25%, 50%, 100%, applied by a human in an external deployment system.

## Operational checklist

1. Capture an OTLP or HAR sample from a non-production environment first.
2. Run `oxidelift shadow ingest` and confirm the event count and drop counters.
3. Inspect the written events and confirm no payload text appears.
4. Build replay cases from a safe, approved dataset.
5. Run `oxidelift shadow replay --sandbox required` on Linux.
6. Treat any refusal as a stop condition, not a warning.
7. Produce a canary plan only from a trusted, verified receipt.
8. Approve each traffic step manually.
