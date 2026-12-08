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
`LocalCowProvider` for tests and offline development. The CLI currently
supports only `--provider local`; this copies a local fixture directory under a
branch root and is not a PostgreSQL connector. Use a sanitized, non-production
fixture as the source:

```bash
mkdir -p examples/shadow/local-db
printf 'local fixture data\n' > examples/shadow/local-db/seed.txt

oxidelift shadow cow create \
  --provider local \
  --source examples/shadow/local-db \
  --root .oxidelift/cow \
  --ttl-seconds 900 \
  --output branch.json
```

The command prints JSON and writes canonical JSON metadata containing the
provider, branch ID, local endpoint, source and root SHA-256 digests, creation
time, TTL and schema URL. It never writes source contents, credentials or a
database dump to the metadata file. Supply this metadata to the local
coordinator or test harness that uses the branch endpoint; replay candidates
remain inside the existing network-isolated replay sandbox and do not receive
provider credentials.

After local stateful setup or replay, destroy the branch and independently
verify cleanup:

```bash
oxidelift shadow cow destroy --provider local --branch branch.json
oxidelift shadow cow verify-cleanup --provider local --branch branch.json
```

`verify-cleanup` exits nonzero while the branch directory remains. Destruction
validates the metadata schema, branch ID, endpoint/root relationship and root
digest before invoking the provider. The provider also rejects unsafe source
paths and escaping symlinks. The Python `managed_branch` context manager
attempts destruction on success, failure and cancellation, and raises
`CowCleanupError` when cleanup fails on an otherwise clean run. Candidate code
receives only a local endpoint variable, never provider credentials.

This local filesystem provider is a lifecycle/test boundary, not a live
database adapter. No remote provider, database network call or automatic
canary/deployment action is available.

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
