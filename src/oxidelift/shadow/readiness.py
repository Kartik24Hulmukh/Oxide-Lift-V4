"""Signed, static parity-readiness reports built only from trusted evidence.

The report is presentation evidence, not a deployment authorization. This
module has no network, router, load-balancer or deployment integration.
"""

from __future__ import annotations

import html
import re
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any, Final, cast

from oxidelift.shadow.canary import verify_canary_plan
from oxidelift.shadow.receipt import verify_replay_receipt
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import canonical_json, sha256_bytes, utc_now

SCHEMA: Final = "https://oxidelift.dev/schemas/parity-readiness/v1"
MAX_RECEIPTS: Final = 10_000
MAX_TOTAL_CASES: Final = 10_000_000
_DIGEST_PREFIX: Final = "sha256:"
_DIGEST: Final = re.compile(r"sha256:[0-9a-f]{64}")


def _digest(document: dict[str, Any]) -> str:
    return _DIGEST_PREFIX + sha256_bytes(canonical_json(document).encode("ascii"))


def parity_readiness_document(
    *,
    replay_receipts: Sequence[dict[str, Any]],
    trusted_receipt_key_ids: Collection[str],
    canary_plan: dict[str, Any],
    trusted_plan_key_ids: Collection[str],
) -> dict[str, Any]:
    """Build a value-free report after verifying every input and its signer."""
    if not replay_receipts:
        raise ValueError("at least one replay receipt is required")
    if len(replay_receipts) > MAX_RECEIPTS:
        raise ValueError("replay receipt limit exceeded")

    timeline: list[dict[str, Any]] = []
    receipt_digests: set[str] = set()
    total_cases = 0
    for receipt in replay_receipts:
        valid, message = verify_replay_receipt(receipt, trusted_receipt_key_ids)
        if not valid:
            raise ValueError(f"unverified replay receipt: {message}")
        digest = _digest(receipt)
        if digest in receipt_digests:
            raise ValueError("duplicate replay receipt")
        receipt_digests.add(digest)
        replay = receipt.get("replay")
        if not isinstance(replay, dict):
            raise ValueError("unverified replay receipt: replay evidence is invalid")
        cases = replay.get("cases")
        parity_pct = replay.get("parity_pct")
        created_at = receipt.get("created_at")
        if (
            not isinstance(cases, int)
            or isinstance(cases, bool)
            or cases < 1
            or not isinstance(parity_pct, int | float)
            or isinstance(parity_pct, bool)
            or not isinstance(created_at, str)
        ):
            raise ValueError("unverified replay receipt: replay evidence is invalid")
        total_cases += cases
        if total_cases > MAX_TOTAL_CASES:
            raise ValueError("aggregate replay case limit exceeded")
        timeline.append(
            {
                "created_at": created_at,
                "receipt_sha256": digest,
                "cases": cases,
                "parity_pct": float(parity_pct),
            }
        )

    plan_valid, plan_message = verify_canary_plan(canary_plan, trusted_plan_key_ids)
    if not plan_valid:
        raise ValueError(f"unverified canary plan: {plan_message}")
    receipt_sha256 = canary_plan.get("receipt_sha256")
    target = canary_plan.get("target")
    steps = canary_plan.get("steps_pct")
    approval = canary_plan.get("approval")
    if receipt_sha256 not in receipt_digests:
        raise ValueError("canary plan is not bound to a supplied replay receipt")
    if (
        not isinstance(target, str)
        or not isinstance(steps, list)
        or not isinstance(approval, dict)
        or approval.get("required") is not True
        or approval.get("approved") is not False
    ):
        raise ValueError("unverified canary plan: canary evidence is invalid")

    timeline.sort(key=lambda item: (item["created_at"], item["receipt_sha256"]))
    return {
        "$schema": SCHEMA,
        "created_at": utc_now(),
        "disposition": "human-approval-required",
        "summary": {
            "verified_runs": len(timeline),
            "total_cases": total_cases,
            "minimum_parity_pct": min(float(item["parity_pct"]) for item in timeline),
            "discrepancies": 0,
        },
        "timeline": timeline,
        "canary": {
            "plan_sha256": _digest(canary_plan),
            "target": target,
            "steps_pct": list(steps),
            "automatic_execution": False,
            "approval_required": True,
            "approval_recorded": False,
        },
        "safety": {
            "deployment_calls": False,
            "network_calls": False,
            "contains_raw_payloads": False,
            "instructions": (
                "A human must review the signed evidence and separately apply each "
                "step in an external deployment system."
            ),
        },
    }


def write_parity_readiness(
    output: Path,
    key_path: Path,
    *,
    replay_receipts: Sequence[dict[str, Any]],
    trusted_receipt_key_ids: Collection[str],
    canary_plan: dict[str, Any],
    trusted_plan_key_ids: Collection[str],
) -> dict[str, Any]:
    """Verify source evidence and write a separately signed report."""
    document = parity_readiness_document(
        replay_receipts=replay_receipts,
        trusted_receipt_key_ids=trusted_receipt_key_ids,
        canary_plan=canary_plan,
        trusted_plan_key_ids=trusted_plan_key_ids,
    )
    signed = write_signed(output, document, key_path)
    valid, message = validate_parity_readiness(signed)
    if not valid:
        raise ValueError(message)
    return signed


def validate_parity_readiness(document: object) -> tuple[bool, str]:
    """Validate the exact v1 report shape and all inert-canary invariants."""
    if not isinstance(document, dict):
        return False, "parity readiness report must be an object"
    if set(document) != {
        "$schema",
        "created_at",
        "disposition",
        "summary",
        "timeline",
        "canary",
        "safety",
        "signature",
    }:
        return False, "parity readiness fields are incomplete or unexpected"
    if document.get("$schema") != SCHEMA:
        return False, "unsupported parity readiness schema"
    if document.get("disposition") != "human-approval-required":
        return False, "report must require human approval"
    if not isinstance(document.get("created_at"), str) or not document["created_at"]:
        return False, "created_at must be a non-empty string"

    summary = document.get("summary")
    if not isinstance(summary, dict) or set(summary) != {
        "verified_runs",
        "total_cases",
        "minimum_parity_pct",
        "discrepancies",
    }:
        return False, "summary fields are invalid"
    runs = summary.get("verified_runs")
    cases = summary.get("total_cases")
    if (
        not isinstance(runs, int)
        or isinstance(runs, bool)
        or not 1 <= runs <= MAX_RECEIPTS
        or not isinstance(cases, int)
        or isinstance(cases, bool)
        or not runs <= cases <= MAX_TOTAL_CASES
        or summary.get("minimum_parity_pct") != 100.0
        or summary.get("discrepancies") != 0
    ):
        return False, "summary does not prove complete parity"

    timeline = document.get("timeline")
    if not isinstance(timeline, list) or len(timeline) != runs:
        return False, "timeline length does not match verified runs"
    digests: set[str] = set()
    counted_cases = 0
    for item in timeline:
        if not isinstance(item, dict) or set(item) != {
            "created_at",
            "receipt_sha256",
            "cases",
            "parity_pct",
        }:
            return False, "timeline entry fields are invalid"
        digest = item.get("receipt_sha256")
        item_cases = item.get("cases")
        created_at = item.get("created_at")
        if (
            not isinstance(created_at, str)
            or not created_at
            or not isinstance(digest, str)
            or _DIGEST.fullmatch(digest) is None
            or digest in digests
            or not isinstance(item_cases, int)
            or isinstance(item_cases, bool)
            or item_cases < 1
            or item.get("parity_pct") != 100.0
        ):
            return False, "timeline entry does not prove complete parity"
        digests.add(digest)
        counted_cases += item_cases
    if counted_cases != cases:
        return False, "timeline case count does not match summary"

    canary = document.get("canary")
    if not isinstance(canary, dict) or set(canary) != {
        "plan_sha256",
        "target",
        "steps_pct",
        "automatic_execution",
        "approval_required",
        "approval_recorded",
    }:
        return False, "canary fields are invalid"
    plan_digest = canary.get("plan_sha256")
    target = canary.get("target")
    steps = canary.get("steps_pct")
    if (
        not isinstance(plan_digest, str)
        or _DIGEST.fullmatch(plan_digest) is None
        or not isinstance(target, str)
        or not target.strip()
        or not isinstance(steps, list)
        or not steps
        or steps[-1] != 100
        or any(not isinstance(step, int) or isinstance(step, bool) for step in steps)
        or tuple(sorted(set(steps))) != tuple(steps)
        or canary.get("automatic_execution") is not False
        or canary.get("approval_required") is not True
        or canary.get("approval_recorded") is not False
    ):
        return False, "canary must remain inert and human-gated"

    safety = document.get("safety")
    if (
        not isinstance(safety, dict)
        or set(safety)
        != {
            "deployment_calls",
            "network_calls",
            "contains_raw_payloads",
            "instructions",
        }
        or safety.get("deployment_calls") is not False
        or safety.get("network_calls") is not False
        or safety.get("contains_raw_payloads") is not False
    ):
        return False, "safety boundary is invalid"
    instructions = safety.get("instructions")
    if not isinstance(instructions, str) or not instructions.strip():
        return False, "safety boundary is invalid"
    return True, "parity readiness report schema is valid"


def verify_parity_readiness(
    document: dict[str, Any], trusted_key_ids: Collection[str] | None = None
) -> tuple[bool, str]:
    valid, message = validate_parity_readiness(document)
    if not valid:
        return False, message
    return verify_document(document, trusted_key_ids)


_STYLES: Final = "\n".join(
    [
        "body{font-family:system-ui,sans-serif;max-width:1080px;margin:0 auto;",
        "padding:2rem;color:#172033;background:#f5f7fa}",
        ".banner{border:4px solid #9b1c1c;background:#fff1f1;",
        "padding:1.25rem;margin:1rem 0}",
        ".grid{display:grid;",
        "grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem}",
        ".card{background:white;border:1px solid #ccd3dd;padding:1rem}",
        "table{width:100%;border-collapse:collapse;background:white}",
        "th,td{padding:.7rem;border:1px solid #ccd3dd;text-align:left}",
        "code{word-break:break-all}",
        ".safe{color:#166534;font-weight:700}",
    ]
)


def render_static_html(
    document: dict[str, Any], trusted_key_ids: Collection[str] | None = None
) -> str:
    """Render verified evidence as dependency-free HTML with no active content."""
    valid, message = verify_parity_readiness(document, trusted_key_ids)
    if not valid:
        raise ValueError(f"unverified parity readiness report: {message}")
    summary = cast(dict[str, object], document["summary"])
    canary = cast(dict[str, object], document["canary"])
    timeline = cast(list[dict[str, object]], document["timeline"])
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item['created_at']))}</td>"
        f"<td><code>{html.escape(str(item['receipt_sha256']))}</code></td>"
        f"<td>{int(cast(int, item['cases']))}</td>"
        f"<td>{float(cast(float, item['parity_pct'])):.1f}%</td>"
        "</tr>"
        for item in timeline
    )
    steps = " -> ".join(
        f"{int(cast(int, step))}%" for step in cast(list[object], canary["steps_pct"])
    )
    target = html.escape(str(canary["target"]))
    created_at = html.escape(str(document["created_at"]))
    verified_runs = int(cast(int, summary["verified_runs"]))
    total_cases = int(cast(int, summary["total_cases"]))
    minimum_parity = float(cast(float, summary["minimum_parity_pct"]))
    discrepancies = int(cast(int, summary["discrepancies"]))
    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>OxideLift parity readiness</title>",
        "<style>",
        _STYLES,
        "</style>",
        "</head>",
        "<body>",
        "<h1>OxideLift parity readiness</h1>",
        f"<p>Signed report created {created_at}</p>",
        '<section class="banner" aria-label="Human approval required">',
        "<h2>HUMAN APPROVAL REQUIRED</h2>",
        "<p>This report is evidence only. It does not authorize or perform a",
        "deployment, traffic shift, router change or network call.</p>",
        "</section>",
        '<section class="grid">',
        f'<div class="card"><strong>Verified runs</strong><p>{verified_runs}</p></div>',
        f'<div class="card"><strong>Verified cases</strong><p>{total_cases}</p></div>',
        '<div class="card"><strong>Minimum parity</strong>',
        f"<p>{minimum_parity:.1f}%</p></div>",
        '<div class="card"><strong>Discrepancies</strong>',
        f"<p>{discrepancies}</p></div>",
        "</section>",
        "<h2>Human-gated canary</h2>",
        '<div class="card">',
        f"<p><strong>Target:</strong> {target}</p>",
        f"<p><strong>Proposed steps:</strong> {steps}</p>",
        '<p class="safe">Automatic execution: disabled</p>',
        "<p>Each step requires separate review and action in an external",
        "deployment system.</p>",
        "</div>",
        "<h2>Verified parity evidence</h2>",
        "<table><thead><tr><th>Created</th><th>Receipt digest</th>",
        "<th>Cases</th><th>Parity</th></tr></thead>",
        f"<tbody>{rows}</tbody></table>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)
