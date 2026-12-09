#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${OXIDELIFT_TEST_DATABASE_URL:-}" ]]; then
  echo "OXIDELIFT_TEST_DATABASE_URL is required" >&2
  exit 2
fi

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

if timeout 8m python -m pytest -q -m postgres \
  tests/shadow/test_postgres_stateful_contract.py \
  tests/shadow/test_postgres_stateful_replay.py >"$LOG" 2>&1; then
  echo "stateful-replay-e2e: PostgreSQL state diff and cleanup checks passed"
else
  echo "stateful-replay-e2e failed; detailed output suppressed to protect fixture data" >&2
  exit 1
fi
