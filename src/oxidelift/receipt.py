from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from oxidelift import __version__
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import utc_now

SCHEMA = "https://oxidelift.dev/schemas/verification/v1"


def verification_document(
    *,
    target: str,
    source_sha256: str,
    generated_files: dict[str, str],
    verification: dict[str, Any],
    thresholds: dict[str, Any],
) -> dict[str, Any]:
    return {
        "$schema": SCHEMA,
        "id": str(uuid.uuid4()),
        "created_at": utc_now(),
        "tool": {"name": "oxidelift", "version": __version__},
        "disposition": "verified",
        "target": target,
        "source_sha256": source_sha256,
        "generated_files": generated_files,
        "verification": verification,
        "thresholds": thresholds,
    }


def write_verification(
    output: Path,
    key_path: Path,
    *,
    target: str,
    source_sha256: str,
    generated_files: dict[str, str],
    verification: dict[str, Any],
    thresholds: dict[str, Any],
) -> dict[str, Any]:
    return write_signed(
        output,
        verification_document(
            target=target,
            source_sha256=source_sha256,
            generated_files=generated_files,
            verification=verification,
            thresholds=thresholds,
        ),
        key_path,
    )


def verify_receipt(document: dict[str, Any]) -> tuple[bool, str]:
    if document.get("$schema") != SCHEMA or document.get("disposition") != "verified":
        return False, "not an OxideLift verification v1 document"
    return verify_document(document)
