from __future__ import annotations

import math
import re
import uuid
from collections.abc import Collection
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, TypeGuard

from oxidelift import __version__
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import ensure_within, sha256_file, utc_now

SCHEMA = "https://oxidelift.dev/schemas/verification/v1"


def _number(value: Any) -> TypeGuard[int | float]:
    if not isinstance(value, int | float) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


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


def verify_receipt(
    document: dict[str, Any],
    trusted_key_ids: Collection[str] | None = None,
) -> tuple[bool, str]:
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
    if not _sha256(document["source_sha256"]):
        return False, "source_sha256 must be a SHA-256 digest"
    generated_files = document["generated_files"]
    if (
        not isinstance(generated_files, dict)
        or not generated_files
        or not all(
            isinstance(path, str)
            and path
            and _sha256(digest)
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
    input_sha256 = verification.get("input_sha256")
    if (
        not isinstance(input_sha256, str)
        or not input_sha256.startswith("sha256:")
        or not _sha256(input_sha256.removeprefix("sha256:"))
    ):
        return False, "verification input_sha256 must be a SHA-256 digest"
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
    return verify_document(document, trusted_key_ids)


def verify_artifacts(document: dict[str, Any], artifacts_dir: Path) -> tuple[bool, str]:
    if not artifacts_dir.is_dir():
        return False, f"artifact directory does not exist: {artifacts_dir}"
    generated_files = document.get("generated_files")
    if not isinstance(generated_files, dict):
        return False, "generated_files must contain file hashes"

    root = artifacts_dir.resolve()
    listed_paths: set[str] = set()
    for relative, expected_digest in generated_files.items():
        if not isinstance(relative, str) or not relative:
            return False, "artifact path must be a non-empty relative POSIX path"
        posix_path = PurePosixPath(relative)
        windows_path = PureWindowsPath(relative)
        if (
            posix_path.is_absolute()
            or windows_path.is_absolute()
            or windows_path.drive
            or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
            or posix_path.as_posix() != relative
        ):
            return False, f"artifact path is not a safe relative path: {relative}"
        try:
            artifact = ensure_within(root, root.joinpath(*posix_path.parts))
        except (OSError, ValueError):
            return False, f"artifact path escapes artifact directory: {relative}"
        if not artifact.is_file():
            return False, f"artifact file is missing: {relative}"
        try:
            actual_digest = sha256_file(artifact)
        except OSError:
            return False, f"artifact file cannot be read: {relative}"
        if actual_digest != expected_digest:
            return False, f"artifact digest mismatch: {relative}"
        listed_paths.add(relative)

    extras = []
    try:
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in listed_paths:
                continue
            if "target" in PurePosixPath(relative).parts or relative == "Cargo.lock":
                continue
            extras.append(relative)
    except OSError:
        return False, f"artifact directory cannot be read: {artifacts_dir}"
    if extras:
        return False, f"artifact directory contains unlisted files: {', '.join(sorted(extras))}"
    return True, "artifact digests match"
