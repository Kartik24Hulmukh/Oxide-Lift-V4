#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${OXIDELIFT_TEST_DATABASE_URL:-}" ]]; then
  echo "OXIDELIFT_TEST_DATABASE_URL is required" >&2
  exit 2
fi

REPORT="$(mktemp)"
trap 'rm -f "$REPORT"' EXIT

if timeout 8m python -m pytest -q -m postgres \
  --junitxml="$REPORT" \
  tests/shadow/test_postgres_stateful_contract.py \
  tests/shadow/test_postgres_stateful_replay.py >/dev/null 2>&1; then
  echo "stateful-replay-e2e: PostgreSQL state diff and cleanup checks passed"
else
  python - "$REPORT" <<'PY'
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

report = Path(sys.argv[1])
if not report.is_file():
    print("stateful-replay-e2e failed before a test report was produced", file=sys.stderr)
    raise SystemExit(1)
try:
    root = ET.parse(report).getroot()
except (ET.ParseError, OSError):
    print("stateful-replay-e2e produced an unreadable test report", file=sys.stderr)
    raise SystemExit(1)
failures: list[str] = []
for case in root.iter("testcase"):
    failure = case.find("failure")
    error = case.find("error")
    outcome = failure if failure is not None else error
    if outcome is None:
        continue
    node = f"{case.get('classname', 'unknown')}::{case.get('name', 'unknown')}"
    kind = outcome.get("type", "failure").rsplit(".", 1)[-1]
    failures.append(f"{node} [{kind}]")
if failures:
    print("stateful-replay-e2e failed:", file=sys.stderr)
    for failure in failures[:20]:
        print(f"  {failure}", file=sys.stderr)
else:
    print("stateful-replay-e2e failed without a recorded test failure", file=sys.stderr)
raise SystemExit(1)
PY
fi
