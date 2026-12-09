"""Signed, local-only control state for cross-process CoW branch cleanup.

The manifest is short-lived operational control state, not replay evidence. It
contains no source contents, endpoint, credential, or private key. Destructive
operations require an Ed25519 signature from an explicitly trusted key.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from oxidelift.errors import OxideLiftError
from oxidelift.shadow.cow import CowBranch, LocalCowProvider
from oxidelift.shadow.provider_policy import (
    BRANCH_PREFIX,
    ensure_branch_name,
    ensure_branch_ttl,
    ensure_connector_permitted,
)
from oxidelift.signing import validate_key_id, verify_document, write_signed
from oxidelift.util import canonical_json, sha256_bytes

SCHEMA: Final = "https://oxidelift.dev/schemas/shadow-cow-control/v1"
PROVIDER: Final = "local"
_BRANCH_ID: Final = re.compile(rf"{re.escape(BRANCH_PREFIX)}[0-9a-f]{{32}}")
_SHA256: Final = re.compile(r"sha256:[0-9a-f]{64}")
_EXPECTED_FIELDS: Final = {
    "$schema",
    "branch_id",
    "branch_root_sha256",
    "created_at",
    "expires_at",
    "ownership_nonce_sha256",
    "provider",
    "source_sha256",
    "ttl_seconds",
    "signature",
}
_FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x400
_MAX_CLOCK_SKEW_SECONDS: Final = 300
_QUARANTINE_PREFIX: Final = ".oxidelift-removing-"
_LEGACY_QUARANTINE: Final = re.compile(
    rf"{re.escape(_QUARANTINE_PREFIX)}[0-9a-f]{{32}}"
)
_HEX_32: Final = re.compile(r"[0-9a-f]{32}")


class CowControlError(OxideLiftError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "COW_CONTROL_INVALID",
        **details: Any,
    ) -> None:
        super().__init__(message, code, details, 5)


@dataclass(frozen=True, slots=True)
class LocalCowControl:
    document: dict[str, Any]
    branch_id: str
    branch_root: Path


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise CowControlError(f"{field} must be a UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise CowControlError(f"{field} must be a UTC timestamp") from exc
    if parsed.tzinfo != UTC or parsed.microsecond:
        raise CowControlError(f"{field} must use whole UTC seconds")
    return parsed


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _digest_text(value: str) -> str:
    return "sha256:" + sha256_bytes(value.encode("utf-8"))


def _is_reparse(metadata: os.stat_result) -> bool:
    attributes = getattr(metadata, "st_file_attributes", 0)
    return bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_real_directory(metadata: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(metadata.st_mode)
        and not stat.S_ISLNK(metadata.st_mode)
        and not _is_reparse(metadata)
    )


def _canonical_existing_directory(path: Path, what: str) -> Path:
    expanded = path.expanduser()
    try:
        metadata = expanded.lstat()
    except OSError as exc:
        raise CowControlError(f"{what} does not exist") from exc
    if not _is_real_directory(metadata):
        raise CowControlError(f"{what} must be a real directory")
    try:
        return expanded.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CowControlError(f"{what} cannot be resolved safely") from exc


def _root_digest(root: Path) -> str:
    return _digest_text(os.path.normcase(str(root)))


def _source_digest(source: str) -> str:
    return _digest_text(source)


def _load_manifest(path: Path) -> dict[str, Any]:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or _is_reparse(metadata):
            raise CowControlError("control manifest must be a real file")
        if metadata.st_size > 64 * 1024:
            raise CowControlError("control manifest exceeds 64 KiB")
        document = json.loads(path.read_text(encoding="utf-8"))
    except CowControlError:
        raise
    except (OSError, ValueError) as exc:
        raise CowControlError("cannot read control manifest") from exc
    if not isinstance(document, dict):
        raise CowControlError("control manifest must be a JSON object")
    return document


def _validate_document(
    document: dict[str, Any],
    *,
    root: Path,
    trusted_key_id: str,
    allow_expired_cleanup: bool = False,
    now: datetime | None = None,
) -> LocalCowControl:
    if set(document) != _EXPECTED_FIELDS:
        raise CowControlError("control manifest fields do not match the schema")
    if document.get("$schema") != SCHEMA or document.get("provider") != PROVIDER:
        raise CowControlError("control manifest schema or provider is not supported")
    branch_id = document.get("branch_id")
    if not isinstance(branch_id, str) or _BRANCH_ID.fullmatch(branch_id) is None:
        raise CowControlError("control manifest branch id is invalid")
    ensure_branch_name(branch_id)
    ttl = document.get("ttl_seconds")
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise CowControlError("control manifest ttl is invalid")
    ensure_branch_ttl(PROVIDER, ttl)
    created = _timestamp(document.get("created_at"), "created_at")
    expires = _timestamp(document.get("expires_at"), "expires_at")
    if expires != created + timedelta(seconds=ttl) or expires <= created:
        raise CowControlError("control manifest expiry does not match its ttl")
    current = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    if created > current + timedelta(seconds=_MAX_CLOCK_SKEW_SECONDS):
        raise CowControlError("control manifest creation time is in the future")
    if current > expires and not allow_expired_cleanup:
        raise CowControlError("control manifest has expired", code="COW_CONTROL_EXPIRED")
    for field in ("branch_root_sha256", "source_sha256", "ownership_nonce_sha256"):
        value = document.get(field)
        if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
            raise CowControlError(f"control manifest {field} is invalid")
    if document["branch_root_sha256"] != _root_digest(root):
        raise CowControlError("control manifest is bound to a different branch root")
    try:
        trusted = validate_key_id(trusted_key_id)
    except ValueError as exc:
        raise CowControlError("trusted signer key id is invalid") from exc
    signature_valid, message = verify_document(document, {trusted})
    if not signature_valid:
        raise CowControlError(f"control manifest signature is not trusted: {message}")
    return LocalCowControl(document=document, branch_id=branch_id, branch_root=root)


def _owned_quarantine_name(branch_id: str) -> str:
    return f"{_QUARANTINE_PREFIX}{branch_id}-{uuid.uuid4().hex}"


def _is_owned_quarantine(name: str, branch_id: str) -> bool:
    prefix = f"{_QUARANTINE_PREFIX}{branch_id}-"
    if not name.startswith(prefix):
        return False
    suffix = name.removeprefix(prefix)
    return _HEX_32.fullmatch(suffix) is not None


def _quarantine_paths(root: Path, branch_id: str) -> tuple[list[Path], list[str]]:
    owned: list[Path] = []
    blocking: list[str] = []
    try:
        children = list(root.iterdir())
    except OSError as exc:
        raise CowControlError(
            "provider root cannot be inspected for quarantine state",
            code="COW_CLEANUP_FAILED",
        ) from exc
    for child in children:
        name = child.name
        is_owned = _is_owned_quarantine(name, branch_id)
        is_legacy = _LEGACY_QUARANTINE.fullmatch(name) is not None
        if not is_owned and not is_legacy:
            continue
        try:
            metadata = child.lstat()
        except OSError as exc:
            raise CowControlError(
                "quarantine path cannot be inspected",
                code="COW_CLEANUP_FAILED",
                quarantine_name=name,
            ) from exc
        if not _is_real_directory(metadata):
            raise CowControlError(
                "quarantine path is not a real directory",
                code="COW_CLEANUP_FAILED",
                quarantine_name=name,
            )
        try:
            resolved = child.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise CowControlError(
                "quarantine path cannot be resolved safely",
                code="COW_CLEANUP_FAILED",
                quarantine_name=name,
            ) from exc
        if resolved.parent != root or resolved != child:
            raise CowControlError(
                "quarantine path escapes the provider root",
                code="COW_CLEANUP_FAILED",
                quarantine_name=name,
            )
        if is_owned:
            owned.append(child)
        else:
            blocking.append(name)
    return owned, sorted(blocking)


def _remove_owned_quarantines(root: Path, branch_id: str) -> bool:
    quarantines, legacy_blockers = _quarantine_paths(root, branch_id)
    if legacy_blockers:
        raise CowControlError(
            "unattributed quarantine directories prevent cleanup verification",
            code="COW_CLEANUP_FAILED",
            quarantine_name=legacy_blockers[0],
            quarantine_count=len(legacy_blockers),
        )
    removed = False
    for quarantine in quarantines:
        try:
            shutil.rmtree(quarantine)
            removed = True
        except OSError as exc:
            raise CowControlError(
                "local copy-on-write quarantine cleanup failed",
                code="COW_CLEANUP_FAILED",
                quarantine_name=quarantine.name,
            ) from exc
    return removed


def create_local_control(
    *,
    root: Path,
    source_root: Path,
    source: str,
    ttl_seconds: int,
    manifest_path: Path,
    signing_key: Path,
    now: datetime | None = None,
) -> LocalCowControl:
    """Create a local branch and persist signed, endpoint-free control state."""
    ensure_connector_permitted(PROVIDER)
    ttl = ensure_branch_ttl(PROVIDER, ttl_seconds)
    if manifest_path.exists() or manifest_path.is_symlink():
        raise CowControlError("control manifest already exists", code="COW_CONTROL_EXISTS")
    canonical_root = _canonical_existing_directory(root, "provider root")
    canonical_source_root = _canonical_existing_directory(source_root, "source root")
    if canonical_root == canonical_source_root:
        raise CowControlError("provider root and source root must be different")
    if (
        canonical_root in canonical_source_root.parents
        or canonical_source_root in canonical_root.parents
    ):
        raise CowControlError("provider root and source root must not overlap")
    provider = LocalCowProvider(canonical_root, canonical_source_root)
    branch: CowBranch | None = None
    try:
        branch = provider.create_branch(source, ttl)
        if _BRANCH_ID.fullmatch(branch.branch_id) is None:
            raise CowControlError("provider returned an invalid branch id")
        created = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
        nonce = secrets.token_hex(32)
        document: dict[str, Any] = {
            "$schema": SCHEMA,
            "provider": PROVIDER,
            "branch_id": branch.branch_id,
            "branch_root_sha256": _root_digest(canonical_root),
            "source_sha256": _source_digest(source),
            "ttl_seconds": ttl,
            "created_at": _format_timestamp(created),
            "expires_at": _format_timestamp(created + timedelta(seconds=ttl)),
            "ownership_nonce_sha256": _digest_text(nonce),
        }
        signed = write_signed(manifest_path, document, signing_key)
        return LocalCowControl(signed, branch.branch_id, canonical_root)
    except BaseException:
        if branch is not None:
            try:
                provider.destroy_branch(branch)
            except BaseException as cleanup_error:
                raise CowControlError(
                    "branch creation failed and cleanup could not be confirmed",
                    code="COW_CLEANUP_FAILED",
                    branch_id=branch.branch_id,
                ) from cleanup_error
        raise


def load_local_control(
    *,
    manifest_path: Path,
    root: Path,
    trusted_key_id: str,
    allow_expired_cleanup: bool = False,
) -> LocalCowControl:
    ensure_connector_permitted(PROVIDER)
    canonical_root = _canonical_existing_directory(root, "provider root")
    return _validate_document(
        _load_manifest(manifest_path),
        root=canonical_root,
        trusted_key_id=trusted_key_id,
        allow_expired_cleanup=allow_expired_cleanup,
    )


def _safe_destination(root: Path, branch_id: str) -> tuple[Path, os.stat_result | None]:
    if _BRANCH_ID.fullmatch(branch_id) is None:
        raise CowControlError("branch id is invalid")
    destination = root / branch_id
    try:
        metadata = destination.lstat()
    except FileNotFoundError:
        return destination, None
    except OSError as exc:
        raise CowControlError("branch path cannot be inspected") from exc
    if not _is_real_directory(metadata):
        raise CowControlError("branch path is not a real provider-owned directory")
    try:
        resolved = destination.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CowControlError("branch path cannot be resolved safely") from exc
    if resolved.parent != root or resolved != destination:
        raise CowControlError("branch path escapes the provider root")
    return destination, metadata


def destroy_local_control(
    *, manifest_path: Path, root: Path, trusted_key_id: str
) -> dict[str, Any]:
    """Verify signed ownership, quarantine the branch, and remove it idempotently.

    The signed manifest remains until ``verify_local_cleanup(..., finalise=True)``
    confirms absence. This enables a second destroy process to authenticate an
    idempotent retry without trusting caller-supplied branch identifiers. Branch
    TTL expiry never disables this narrowly scoped cleanup authority.
    """
    control = load_local_control(
        manifest_path=manifest_path,
        root=root,
        trusted_key_id=trusted_key_id,
        allow_expired_cleanup=True,
    )
    removed = _remove_owned_quarantines(control.branch_root, control.branch_id)
    destination, original = _safe_destination(control.branch_root, control.branch_id)
    if original is not None:
        quarantine = control.branch_root / _owned_quarantine_name(control.branch_id)
        try:
            destination.rename(quarantine)
            quarantined = quarantine.lstat()
            if not _is_real_directory(quarantined):
                raise CowControlError("quarantined branch is not a real directory")
            if os.name != "nt" and (quarantined.st_dev, quarantined.st_ino) != (
                original.st_dev,
                original.st_ino,
            ):
                raise CowControlError("branch path changed during cleanup")
            shutil.rmtree(quarantine)
            removed = True
        except CowControlError:
            raise
        except OSError as exc:
            raise CowControlError(
                "local copy-on-write branch cleanup failed",
                code="COW_CLEANUP_FAILED",
                quarantine_name=quarantine.name,
            ) from exc
    return {
        "ok": True,
        "provider": PROVIDER,
        "removed": removed,
        "cleanup_verified": True,
        "branch_id_sha256": _digest_text(control.branch_id),
    }


def verify_local_cleanup(
    *,
    manifest_path: Path,
    root: Path,
    trusted_key_id: str,
    finalise: bool = False,
) -> dict[str, Any]:
    """Prove branch absence and optionally remove its short-lived manifest."""
    control = load_local_control(
        manifest_path=manifest_path,
        root=root,
        trusted_key_id=trusted_key_id,
        allow_expired_cleanup=True,
    )
    destination, metadata = _safe_destination(control.branch_root, control.branch_id)
    owned_quarantines, legacy_blockers = _quarantine_paths(
        control.branch_root, control.branch_id
    )
    quarantine_pending = len(owned_quarantines) + len(legacy_blockers)
    absent = metadata is None and not destination.exists() and quarantine_pending == 0
    manifest_digest = "sha256:" + sha256_bytes(
        canonical_json(control.document).encode("ascii")
    )
    if finalise:
        if not absent:
            raise CowControlError(
                "cannot finalise control state while branch cleanup is incomplete"
            )
        try:
            manifest_path.unlink()
        except OSError as exc:
            raise CowControlError(
                "control manifest finalisation failed", code="COW_CLEANUP_FAILED"
            ) from exc
    return {
        "ok": absent,
        "provider": PROVIDER,
        "cleanup_verified": absent,
        "finalised": finalise and absent,
        "quarantine_pending": quarantine_pending,
        "branch_id_sha256": _digest_text(control.branch_id),
        "manifest_sha256": manifest_digest,
    }
