# PostgreSQL Stateful Replay Proof

This document describes the opt-in proof that OxideLift can replay
database-derived state through the existing hermetic replay path without
giving handler code any database access.

## What is proven

- A trusted test coordinator creates a randomised `oxidelift_test_<24 hex>`
  schema and a matching `NOLOGIN` role with only `USAGE`, `SELECT` and
  `UPDATE` privileges.
- Committed debit transitions are executed through that least-privilege role
  and projected into plain replay cases (`account_id`, `balance`, `debit`).
- Reference and candidate handlers run through `oxidelift.shadow.replay` with
  `sandbox_mode="required"`. They receive no connection string, SQL text or
  credential, and network isolation stays effective.
- Observed parity must be 100%, and the resulting `shadow-replay/v1` receipt
  must verify against an explicit trusted-key allowlist.
- A fake marker value is seeded in a fixture table and placed in a divergent
  replay request. The proof asserts it never appears in receipts, discrepancy
  evidence, error messages, captured stdout/stderr or logs.
- Cleanup is checked after success, handler failure, timeout, cancellation and
  partial setup. After each case an admin query confirms that no prefixed
  schema, role or database remains.

## Trust boundary

The coordinator is the only component that holds the database URL. It reads
it from `OXIDELIFT_TEST_DATABASE_URL`, accepts only `localhost`, `127.0.0.1`
or `::1`, and passes credentials to `psql` through a private environment that
is never inherited by replay workers. Replay workers keep the minimal
environment and network sandbox defined in `oxidelift.sandbox`.

Every destructive statement validates its identifier against the exact
`oxidelift_test_<24 lowercase hex>` shape first, so a malformed or injected
name is refused before SQL is built.

## What is not proven

- This is not a hosted copy-on-write provider. Neon and Aurora connectors
  remain refused by `oxidelift.shadow.provider_policy` until their annex
  implementation items are complete.
- Handlers do not issue their own queries. Direct candidate database access is
  forbidden by `AGENTS.md` invariant 5 and is out of scope.
- The proof covers one deterministic schema. It demonstrates the boundary, not
  coverage of arbitrary production schemas.

## Running it

CI runs the `Stateful Replay E2E` workflow against the immutable
`postgres:16.6-alpine@sha256:1d04b9ba1d4996401f2552b51beda8187f175c0645c091e4781134fc9c9a3eef`
service image with password authentication and bubblewrap installed. The
password is fixed test-only data for the isolated CI service, not a production
secret. Locally:

```bash
export OXIDELIFT_TEST_DATABASE_URL=postgresql://postgres:oxidelift-ci-only@127.0.0.1:5432/oxidelift_test
bash scripts/run_stateful_replay_e2e.sh
```

The script suppresses detailed pytest output on failure so fixture data cannot
reach CI logs. Without the variable, the integration tests are skipped and the
always-on contract tests in `tests/shadow/test_postgres_stateful_contract.py`
still check identifier validation, handler isolation, immutable image pinning,
password authentication and workflow pinning.
