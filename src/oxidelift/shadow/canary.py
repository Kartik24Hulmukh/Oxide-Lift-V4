"""Signed, inert canary plans.

OxideLift produces evidence and a progression plan only. It never calls a
router, deployment API or load balancer. A human-operated external system must
apply every step separately.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Collection
from pathlib import Path
from typing import Any, Final

from oxidelift import __version__
from oxidelift.signing import validate_key_id, verify_document, write_signed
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
    if re.fullmatch(r"sha256:[0-9a-f]{64}", receipt_sha256) is None:
        raise ValueError("receipt_sha256 must be a sha256: digest")
    validate_key_id(trusted_receipt_key_id)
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
    if not isinstance(document.get("created_at"), str) or not document["created_at"]:
        return False, "created_at must be a non-empty string"
    tool = document.get("tool")
    if (
        not isinstance(tool, dict)
        or not isinstance(tool.get("name"), str)
        or not tool["name"].strip()
        or not isinstance(tool.get("version"), str)
        or not tool["version"].strip()
    ):
        return False, "tool metadata is invalid"
    target = document.get("target")
    if not isinstance(target, str) or not target.strip():
        return False, "target must be a non-empty string"
    receipt_sha256 = document.get("receipt_sha256")
    if (
        not isinstance(receipt_sha256, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", receipt_sha256) is None
    ):
        return False, "receipt_sha256 must be a sha256: digest"
    trusted_receipt_key_id = document.get("trusted_receipt_key_id")
    if not isinstance(trusted_receipt_key_id, str):
        return False, "trusted_receipt_key_id must be a sha256 key id"
    try:
        validate_key_id(trusted_receipt_key_id)
    except ValueError:
        return False, "trusted_receipt_key_id must be a sha256 key id"
    stop_conditions = document.get("stop_conditions")
    if (
        not isinstance(stop_conditions, list)
        or not stop_conditions
        or not all(isinstance(item, str) and item.strip() for item in stop_conditions)
    ):
        return False, "stop_conditions must be a non-empty list of strings"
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
