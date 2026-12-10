"""Concise, zero-PII WorldLock pull-request diagnosis."""

from __future__ import annotations

import re
from collections.abc import Collection
from pathlib import Path
from typing import Any, Final

from oxidelift.shadow.receipt import validate_replay_receipt, verify_replay_receipt
from oxidelift.signing import validate_key_id
from oxidelift.util import sha256_file

_IDENTIFIER: Final = re.compile(r"^[A-Za-z0-9_./:{}-]{1,256}$")
_DETERMINISTIC: Final = "CONFIRMED_DETERMINISTIC_REGRESSION"


class PRCommentError(ValueError):
    """A bounded, value-free PR-diagnosis refusal."""


def _identifier(value: str, what: str) -> str:
    if _IDENTIFIER.fullmatch(value) is None:
        raise PRCommentError(f"{what} is invalid")
    return value


def verified_receipt_digest(
    receipt_path: Path,
    trusted_key_ids: Collection[str],
) -> tuple[dict[str, Any], str]:
    """Verify a replay receipt and return only its document and file digest."""
    trusted = {validate_key_id(value) for value in trusted_key_ids}
    if not trusted:
        raise PRCommentError("at least one trusted signer is required")
    valid, message, document = verify_replay_receipt(receipt_path, trusted)
    schema_valid, _ = validate_replay_receipt(document)
    if not valid or not schema_valid:
        raise PRCommentError("verified replay receipt is required")
    signature = document.get("signature")
    key_id = signature.get("key_id") if isinstance(signature, dict) else None
    if key_id not in trusted:
        raise PRCommentError("replay receipt signer is not trusted")
    return document, sha256_file(receipt_path)


def render_pr_diagnosis(
    *,
    status: str,
    route_or_function: str,
    replay_command: str,
    run_id: str,
    cluster_id: str,
    receipt_path: Path,
    trusted_key_ids: Collection[str],
) -> str | None:
    """Render at most three principal lines, or stay silent for non-determinism."""
    if status != _DETERMINISTIC:
        return None
    route = _identifier(route_or_function, "route or function identifier")
    run = _identifier(run_id, "run id")
    cluster = _identifier(cluster_id, "cluster id")
    if "\n" in replay_command or "\r" in replay_command or len(replay_command) > 512:
        raise PRCommentError("replay command is invalid")
    allowed_prefix = "oxidelift shadow pr-check "
    if not replay_command.startswith(allowed_prefix):
        raise PRCommentError("replay command must use the approved pr-check entry point")
    _, digest = verified_receipt_digest(receipt_path, trusted_key_ids)
    return "\n".join(
        (
            f"WorldLock: deterministic regression at {route}.",
            f"Replay: `{replay_command}`",
            "Inspect: "
            f"`oxidelift_query_discrepancy(run_id={run}, cluster_id={cluster})`; "
            f"receipt sha256:{digest}.",
        )
    )
