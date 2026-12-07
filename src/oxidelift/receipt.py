from __future__ import annotations

import math
import uuid
from pathlib import Path
from typing import Any, TypeGuard

from oxidelift import __version__
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import utc_now

SCHEMA = "https://oxidelift.dev/schemas/verification/v1"


def _number(value: Any) -> TypeGuard[int | float]:
    if not isinstance(value, int | float) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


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
    required_fields = {
        "target",
        "source_sha256",
        "generated_files",
        "verification",
        "thresholds",
        "signature",
    }
    missing_fields = required_fields.difference(document)
    if missing_fields:
        return False, f"missing required field(s): {', '.join(sorted(missing_fields))}"
    if not isinstance(document["target"], str) or not document["target"].strip():
        return False, "target must be a non-empty string"
    if not isinstance(document["source_sha256"], str) or not document["source_sha256"]:
        return False, "source_sha256 must be a non-empty string"
    generated_files = document["generated_files"]
    if (
        not isinstance(generated_files, dict)
        or not generated_files
        or not all(
            isinstance(path, str)
            and path
            and isinstance(digest, str)
            and digest
            for path, digest in generated_files.items()
        )
    ):
        return False, "generated_files must contain file hashes"
    thresholds = document["thresholds"]
    if not isinstance(thresholds, dict):
        return False, "thresholds must be an object"
    minimum_parity = thresholds.get("minimum_parity_pct")
    minimum_cpu_reduction = thresholds.get("minimum_cpu_reduction_pct")
    if not _number(minimum_parity) or minimum_parity != 100.0:
        return False, "thresholds minimum_parity_pct must equal 100"
    if (
        not _number(minimum_cpu_reduction)
        or not 40.0 <= minimum_cpu_reduction <= 100.0
    ):
        return False, "thresholds minimum_cpu_reduction_pct must be between 40 and 100"
    verification = document["verification"]
    if not isinstance(verification, dict):
        return False, "verification must be an object"
    parity = verification.get("parity_pct")
    cpu_reduction = verification.get("cpu_reduction_pct")
    if not _number(parity) or parity != 100.0:
        return False, "verification parity_pct must equal 100"
    if not _number(cpu_reduction) or cpu_reduction < minimum_cpu_reduction:
        return False, "verification cpu_reduction_pct is below its threshold"
    sandbox = verification.get("sandbox")
    if (
        not isinstance(sandbox, dict)
        or sandbox.get("network_isolated") is not True
        or sandbox.get("effective") != "isolated"
    ):
        return False, "verification requires effective network isolation"
    return verify_document(document)
