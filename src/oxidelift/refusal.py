from __future__ import annotations

import uuid
from collections.abc import Collection
from pathlib import Path
from typing import Any

from oxidelift import __version__
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import redact, utc_now

SCHEMA = "https://oxidelift.dev/schemas/refusal/v1"


def refusal_document(
    *,
    reason_code: str,
    message: str,
    target: str | None,
    evidence: dict[str, Any] | None = None,
    requirements: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "$schema": SCHEMA,
        "id": str(uuid.uuid4()),
        "created_at": utc_now(),
        "tool": {"name": "oxidelift", "version": __version__},
        "disposition": "refused",
        "target": target,
        "reason": {"code": reason_code, "message": message},
        "requirements": redact(requirements or {}),
        "evidence": redact(evidence or {}),
    }


def write_refusal(
    output: Path,
    key_path: Path,
    *,
    reason_code: str,
    message: str,
    target: str | None,
    evidence: dict[str, Any] | None = None,
    requirements: dict[str, Any] | None = None,
) -> dict[str, Any]:
    document = refusal_document(
        reason_code=reason_code,
        message=message,
        target=target,
        evidence=evidence,
        requirements=requirements,
    )
    return write_signed(output, document, key_path)


def verify_refusal(
    document: dict[str, Any],
    trusted_key_ids: Collection[str] | None = None,
) -> tuple[bool, str]:
    required = {"$schema", "id", "created_at", "tool", "disposition", "reason", "signature"}
    missing = required.difference(document)
    if missing:
        return False, f"missing fields: {', '.join(sorted(missing))}"
    if document.get("$schema") != SCHEMA or document.get("disposition") != "refused":
        return False, "not an OxideLift refusal v1 document"
    reason = document.get("reason")
    if not isinstance(reason, dict) or not reason.get("code") or not reason.get("message"):
        return False, "invalid reason object"
    return verify_document(document, trusted_key_ids)
