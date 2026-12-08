#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

STATE="${OXIDELIFT_SHADOW_E2E_STATE:-.oxidelift/shadow-e2e}"
rm -rf "$STATE"
mkdir -p "$STATE"

step() {
  printf 'shadow-e2e: %s\n' "$1"
}

step "initialize signing state"
oxidelift init --config "$STATE/oxidelift.toml"
SIGNING_KEY="$STATE/.oxidelift/signing-key.pem"
KEY_ID="$(oxidelift key show --signing-key "$SIGNING_KEY" | python -c 'import json,sys; print(json.load(sys.stdin)["key_id"])')"

step "ingest HAR and check persisted events"
oxidelift shadow ingest examples/shadow/capture.har \
  --kind har \
  --output "$STATE/events.jsonl"
test -s "$STATE/events.jsonl"
if grep -Fq 'not-persisted' "$STATE/events.jsonl"; then
  echo "raw HAR values leaked into persisted shadow events" >&2
  exit 1
fi

step "run isolated replay and verify trusted receipt"
oxidelift shadow replay \
  --reference-source examples/shadow/reference_handler.py \
  --reference-symbol handle \
  --candidate-source examples/shadow/candidate_handler.py \
  --candidate-symbol handle \
  --cases examples/shadow/cases.jsonl \
  --sandbox required \
  --receipt-out "$STATE/replay-receipt.json" \
  --refusal-out "$STATE/unexpected-refusal.json" \
  --signing-key "$SIGNING_KEY"
test ! -e "$STATE/unexpected-refusal.json"

oxidelift shadow receipt verify "$STATE/replay-receipt.json" \
  --trusted-key-id "$KEY_ID" \
  --require-trusted \
  --reference-source examples/shadow/reference_handler.py \
  --candidate-source examples/shadow/candidate_handler.py \
  --cases examples/shadow/cases.jsonl

step "create and verify inert canary plan"
oxidelift shadow canary plan \
  --receipt "$STATE/replay-receipt.json" \
  --trusted-key-id "$KEY_ID" \
  --signing-key "$SIGNING_KEY" \
  --output "$STATE/canary-plan.json" \
  --reference-source examples/shadow/reference_handler.py \
  --candidate-source examples/shadow/candidate_handler.py \
  --cases examples/shadow/cases.jsonl
oxidelift shadow canary verify "$STATE/canary-plan.json" \
  --trusted-key-id "$KEY_ID"

step "confirm divergent replay produces a signed refusal"
set +e
oxidelift shadow replay \
  --reference-source examples/shadow/reference_handler.py \
  --reference-symbol handle \
  --candidate-source examples/shadow/divergent_handler.py \
  --candidate-symbol handle \
  --cases examples/shadow/cases.jsonl \
  --sandbox required \
  --receipt-out "$STATE/divergent-replay-receipt.json" \
  --refusal-out "$STATE/expected-refusal.json" \
  --signing-key "$SIGNING_KEY"
status=$?
set -e
if [[ "$status" -ne 5 ]]; then
  echo "divergent replay exited $status; expected 5" >&2
  exit 1
fi

test ! -e "$STATE/divergent-replay-receipt.json"
test -s "$STATE/expected-refusal.json"
step "verify trusted signed refusal"
oxidelift refusal verify "$STATE/expected-refusal.json" \
  --trusted-key-id "$KEY_ID" \
  --require-trusted

step "assert parity, isolation, and canary approval gates"
python - "$STATE/replay-receipt.json" "$STATE/canary-plan.json" <<'PY'
import json
import sys
from pathlib import Path

receipt = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
plan = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
assert receipt["replay"]["sandbox"]["network_isolated"] is True
assert receipt["replay"]["sandbox"]["effective"] == "isolated"
assert receipt["replay"]["parity_pct"] == 100.0
assert plan["automatic_execution"] is False
assert plan["approval"]["required"] is True
assert plan["approval"]["approved"] is False
PY
