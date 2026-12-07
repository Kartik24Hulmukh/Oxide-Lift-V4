"""Signed, inert canary plans.

OxideLift produces evidence and a progression plan only. It never calls a
router, deployment API or load balancer. A human-operated external system must
apply every step separately.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from pathlib import Path
from typing import Any, Final

from oxidelift import __version__
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import utc_now

SCHEMA: Final = "https://oxidelift.dev/schemas/canary-plan/v1"
DEFAULT_STEPS: Final = (1, 5, 25, 50, 100)


def canary_plan_document(
    *,
    target: str,
    receipt_sha256: str,
    trusted_receipt_key_id: str,
    steps: tuple[int, ...] = DEFAULT_STEPS,
) -> dict[str, Any]:
    """Create an inert plan that is explicitly not an execution authorization."""
    if not target.strip():
        raise ValueError("target must be non-empty")
    if not receipt_sha256.startswith("sha256:") or len(receipt_sha256) != 71:
        raise ValueError("receipt_sha256 must be a sha256: digest")
    if not steps or steps[-1] != 100 or any(step < 1 or step > 100 for step in steps):
        raise ValueError("canary steps must end at 100 and stay between 1 and 100")
    if tuple(sorted(set(steps))) != steps:
        raise ValueError("canary steps must be strictly increasing")
    return {
        "$schema": SCHEMA,
        "id": str(uuid.uuid4()),
        "created_at": utc_now(),
        "tool": {"name": "oxidelift", "version": __version__},
        "disposition": "plan-only",
        "target": target,
        "receipt_sha256": receipt_sha256,
        "trusted_receipt_key_id": trusted_receipt_key_id,
        "steps_pct": list(steps),
        "automatic_execution": False,
        "approval": {
            "required": True,
            "approved": False,
            "instructions": "Apply each step in an external deployment system after human review.",
        },
        "stop_conditions": [
            "any parity discrepancy",
            "error-rate regression",
            "latency regression",
            "resource-budget violation",
            "operator cancellation",
        ],
    }


def write_canary_plan(
    output: Path,
    key_path: Path,
    *,
    target: str,
    receipt_sha256: str,
    trusted_receipt_key_id: str,
    steps: tuple[int, ...] = DEFAULT_STEPS,
) -> dict[str, Any]:
    return write_signed(
        output,
        canary_plan_document(
            target=target,
            receipt_sha256=receipt_sha256,
            trusted_receipt_key_id=trusted_receipt_key_id,
            steps=steps,
        ),
        key_path,
    )


def verify_canary_plan(
    document: dict[str, Any], trusted_key_ids: Collection[str] | None = None
) -> tuple[bool, str]:
    """Verify a plan and reject any document that implies automatic execution."""
    if document.get("$schema") != SCHEMA or document.get("disposition") != "plan-only":
        return False, "not an OxideLift canary plan v1 document"
    if document.get("automatic_execution") is not False:
        return False, "canary plan must not authorize automatic execution"
    approval = document.get("approval")
    if (
        not isinstance(approval, dict)
        or approval.get("required") is not True
        or approval.get("approved") is not False
    ):
        return False, "canary plan must require a separate human approval"
    steps = document.get("steps_pct")
    if (
        not isinstance(steps, list)
        or not steps
        or steps[-1] != 100
        or any(not isinstance(step, int) or isinstance(step, bool) for step in steps)
        or tuple(sorted(set(steps))) != tuple(steps)
    ):
        return False, "invalid canary steps"
    return verify_document(document, trusted_key_ids)
