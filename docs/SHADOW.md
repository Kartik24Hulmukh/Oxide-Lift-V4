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

A Linux eBPF collector boundary is available under
`oxidelift shadow collector`. It is disabled by default and has no attachable
object yet; `doctor` reports host capability only, `run` fails closed, and
`ingest-fixture` enables deterministic cross-platform tests. Fixture mode is
not proof of kernel attachment. See `docs/EBPF_COLLECTOR.md`.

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

Route normalisation also collapses value-like path segments to `{opaque}`:
JWT-shaped segments, e-mail-shaped segments, long mixed-class URL-safe tokens
and all-caps underscore constants. Static route vocabulary such as
`/tokens/refresh`, `/mailboxes/inbox` and `/password/reset` is preserved, so
grouping stays readable without leaking identifiers.

The deterministic privacy corpus in `examples/shadow/privacy-corpus.har` and
`examples/shadow/privacy-corpus.otel.json` exercises nested payloads, sensitive
markers, query strings, dynamic routes, binary content and malformed records.
`tests/shadow/test_privacy_regression.py` also checks the body-size boundary and
asserts that marker values do not appear in event JSONL, replay receipts, canary
plans, discrepancy evidence, warnings or CLI output.

Run the corpus checks locally with:

```bash
python -m pytest -q tests/shadow/test_privacy_regression.py
oxidelift shadow ingest examples/shadow/privacy-corpus.har --kind har --output /tmp/oxidelift-events.jsonl
oxidelift shadow ingest examples/shadow/privacy-corpus.otel.json --kind otel --output /tmp/oxidelift-otel-events.jsonl
```

The fixture values are intentionally fake and must never be replaced with
production captures or real credentials.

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
