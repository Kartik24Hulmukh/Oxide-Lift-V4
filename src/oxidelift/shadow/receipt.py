from __future__ import annotations

import math
import re
from collections.abc import Collection
from pathlib import Path
from typing import Any

from oxidelift.signing import verify_document, write_signed
from oxidelift.util import canonical_json, load_jsonl, sha256_bytes, sha256_file, utc_now

SCHEMA = "https://oxidelift.dev/schemas/shadow-replay/v1"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DOCUMENT_FIELDS = {
    "$schema",
    "created_at",
    "disposition",
    "reference",
    "candidate",
    "thresholds",
    "replay",
    "signature",
}


def _digest(value: Any) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _number(value: Any) -> bool:
    if not isinstance(value, int | float) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def replay_receipt_document(
    *,
    payload: dict[str, Any],
    reference_source: Path,
    reference_symbol: str,
    candidate_source: Path,
    candidate_symbol: str,
) -> dict[str, Any]:
    """Build the single supported shadow-replay/v1 document shape."""
    return {
        "$schema": SCHEMA,
        "created_at": utc_now(),
        "disposition": "verified",
        "reference": {
            "symbol": reference_symbol,
            "source_sha256": sha256_file(reference_source),
        },
        "candidate": {
            "symbol": candidate_symbol,
            "source_sha256": sha256_file(candidate_source),
        },
        "thresholds": {"minimum_parity_pct": 100.0},
        "replay": {
            "cases": payload["cases"],
            "passed": payload["passed"],
            "parity_pct": payload["parity_pct"],
            "input_sha256": payload["input_sha256"],
            "sandbox": payload["sandbox"],
        },
    }


def write_replay_receipt(
    output: Path,
    key_path: Path,
    *,
    payload: dict[str, Any],
    reference_source: Path,
    reference_symbol: str,
    candidate_source: Path,
    candidate_symbol: str,
) -> dict[str, Any]:
    return write_signed(
        output,
        replay_receipt_document(
            payload=payload,
            reference_source=reference_source,
            reference_symbol=reference_symbol,
            candidate_source=candidate_source,
            candidate_symbol=candidate_symbol,
        ),
        key_path,
    )


def validate_replay_receipt(document: dict[str, Any]) -> tuple[bool, str]:
    if document.get("$schema") != SCHEMA or document.get("disposition") != "verified":
        return False, "not an OxideLift shadow replay v1 document"
    if set(document) != _DOCUMENT_FIELDS:
        return False, "shadow replay receipt fields are incomplete or unexpected"
    if not isinstance(document["created_at"], str) or not document["created_at"]:
        return False, "created_at must be a non-empty string"
    for role in ("reference", "candidate"):
        artifact = document[role]
        if not isinstance(artifact, dict) or set(artifact) != {"symbol", "source_sha256"}:
            return False, f"{role} must contain a symbol and source digest"
        if not isinstance(artifact["symbol"], str) or not artifact["symbol"].strip():
            return False, f"{role} symbol must be non-empty"
        if not _digest(artifact["source_sha256"]):
            return False, f"{role} source_sha256 must be a SHA-256 digest"
    thresholds = document["thresholds"]
    if (
        not isinstance(thresholds, dict)
        or set(thresholds) != {"minimum_parity_pct"}
        or not _number(thresholds.get("minimum_parity_pct"))
        or thresholds["minimum_parity_pct"] != 100.0
    ):
        return False, "minimum_parity_pct must equal 100"
    replay = document["replay"]
    if not isinstance(replay, dict) or set(replay) != {
        "cases",
        "passed",
        "parity_pct",
        "input_sha256",
        "sandbox",
    }:
        return False, "replay fields are incomplete or unexpected"
    cases = replay["cases"]
    passed = replay["passed"]
    if (
        not isinstance(cases, int)
        or isinstance(cases, bool)
        or cases < 1
        or not isinstance(passed, int)
        or isinstance(passed, bool)
        or passed != cases
    ):
        return False, "replay case and pass counts must be equal positive integers"
    if not _number(replay["parity_pct"]) or replay["parity_pct"] != 100.0:
        return False, "replay parity_pct must equal 100"
    input_sha256 = replay["input_sha256"]
    if (
        not isinstance(input_sha256, str)
        or not input_sha256.startswith("sha256:")
        or not _digest(input_sha256.removeprefix("sha256:"))
    ):
        return False, "input_sha256 must be a sha256: digest"
    sandbox = replay["sandbox"]
    if (
        not isinstance(sandbox, dict)
        or set(sandbox)
        != {"requested", "effective", "backend", "network_isolated", "warning"}
        or sandbox.get("requested") not in {"required", "auto", "disabled"}
        or sandbox.get("network_isolated") is not True
        or sandbox.get("effective") != "isolated"
        or not isinstance(sandbox.get("backend"), str)
        or not sandbox["backend"]
        or sandbox.get("warning") is not None
    ):
        return False, "replay requires effective network isolation"
    return True, "shadow replay receipt schema is valid"


def verify_replay_receipt(
    document: dict[str, Any],
    trusted_key_ids: Collection[str] | None = None,
) -> tuple[bool, str]:
    valid, message = validate_replay_receipt(document)
    if not valid:
        return False, message
    return verify_document(document, trusted_key_ids)


def _cases_digest(path: Path) -> str:
    rows = load_jsonl(path)
    serialized: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or "request" not in row:
            raise ValueError("invalid replay cases")
        serialized.append(canonical_json({"request": row["request"]}) + "\n")
    if not serialized:
        raise ValueError("empty replay cases")
    return "sha256:" + sha256_bytes("".join(serialized).encode("ascii"))


def verify_replay_sources(
    document: dict[str, Any],
    *,
    reference_source: Path,
    candidate_source: Path,
    cases: Path,
) -> tuple[bool, str]:
    """Bind signed source and case digests to explicit local artifacts."""
    valid, message = validate_replay_receipt(document)
    if not valid:
        return False, message
    paths = (reference_source, candidate_source, cases)
    for path in paths:
        if not path.is_file():
            return False, "a source or cases artifact is missing or unreadable"
    try:
        reference_digest = sha256_file(reference_source)
        candidate_digest = sha256_file(candidate_source)
        input_digest = _cases_digest(cases)
    except (OSError, UnicodeError, ValueError):
        return False, "a source or cases artifact is missing or unreadable"
    if reference_digest != document["reference"]["source_sha256"]:
        return False, "reference source digest does not match"
    if candidate_digest != document["candidate"]["source_sha256"]:
        return False, "candidate source digest does not match"
    if input_digest != document["replay"]["input_sha256"]:
        return False, "cases digest does not match"
    return True, "source and cases digests match"
