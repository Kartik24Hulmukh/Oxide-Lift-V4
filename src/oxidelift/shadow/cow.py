"""Copy-on-write database branch lifecycle contracts.

Real provider connectors are deliberately separate from replay handlers. The
candidate never receives provider credentials. The coordinator guarantees a
branch-destroy attempt on success, failure and cancellation.
"""

from __future__ import annotations

import re
import shutil
import stat
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Protocol, TypeVar

from oxidelift.errors import OxideLiftError
from oxidelift.shadow.endpoint_guard import candidate_endpoint_env
from oxidelift.shadow.provider_policy import (
    BRANCH_PREFIX,
    ensure_branch_name,
    ensure_branch_ttl,
    ensure_connector_permitted,
    ensure_lifecycle_ttl,
)
from oxidelift.util import ensure_within


@dataclass(frozen=True, slots=True)
class CowBranch:
    provider: str
    branch_id: str
    endpoint: str


class CowProvider(Protocol):
    """Minimal provider boundary for creating and destroying an isolated branch."""

    @property
    def name(self) -> str: ...

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch: ...

    def destroy_branch(self, branch: CowBranch) -> None: ...


class LocalCowProvider:
    """Filesystem-backed CoW test provider with no credential or network access."""

    def __init__(self, root: Path, source_root: Path) -> None:
        ensure_connector_permitted("local")
        self._root = root.expanduser().resolve()
        self._source_root = source_root.expanduser().resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        if not self._root.is_dir() or self._root.is_symlink():
            raise ValueError("provider root must be a real directory")
        if not self._source_root.is_dir() or self._source_root.is_symlink():
            raise ValueError("configured source root does not exist or is not a real directory")
        if (
            self._root == self._source_root
            or self._root in self._source_root.parents
            or self._source_root in self._root.parents
        ):
            raise ValueError("provider root and source root must not overlap")

    @property
    def name(self) -> str:
        return "local"

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        ensure_branch_ttl(self.name, ttl_seconds)
        relative = PurePosixPath(source)
        windows = PureWindowsPath(source)
        if (
            not source
            or relative.is_absolute()
            or windows.is_absolute()
            or windows.drive
            or "\\" in source
            or any(part in {"", ".", ".."} for part in source.split("/"))
        ):
            raise ValueError("source must be a safe relative path")
        source_path = ensure_within(
            self._source_root, self._source_root.joinpath(*relative.parts)
        )
        if not source_path.is_dir() or source_path.is_symlink():
            raise ValueError("source must be a real directory")
        self._validate_source_tree(source_path)
        branch_id = ensure_branch_name(f"{BRANCH_PREFIX}{uuid.uuid4().hex}")
        destination = self._root / branch_id
        destination.mkdir(mode=0o700)
        try:
            shutil.copytree(source_path, destination, dirs_exist_ok=True, symlinks=False)
        except BaseException as exc:
            try:
                shutil.rmtree(destination)
            except OSError as cleanup_error:
                raise CowCleanupError(
                    "local copy-on-write branch cleanup failed", branch_id=branch_id
                ) from cleanup_error
            raise exc
        return CowBranch(self.name, branch_id, str(destination.resolve(strict=True)))

    def _validate_source_tree(self, source: Path) -> None:
        try:
            for path in source.rglob("*"):
                metadata = path.lstat()
                if stat.S_ISLNK(metadata.st_mode):
                    raise ValueError("source contains a symlink")
                if not (stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)):
                    raise ValueError("source contains a special filesystem entry")
                ensure_within(source, path.resolve(strict=True))
        except ValueError:
            raise
        except (OSError, RuntimeError) as exc:
            raise ValueError("source contains an invalid filesystem entry") from exc

    def destroy_branch(self, branch: CowBranch) -> None:
        if (
            branch.provider != self.name
            or re.fullmatch(rf"{re.escape(BRANCH_PREFIX)}[0-9a-f]{{32}}", branch.branch_id)
            is None
        ):
            raise ValueError("branch does not belong to this local provider")
        destination = self._root / branch.branch_id
        try:
            metadata = destination.lstat()
            resolved = ensure_within(self._root, destination.resolve(strict=True))
        except FileNotFoundError:
            return
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValueError("branch path escapes provider root") from exc
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISDIR(metadata.st_mode)
            or resolved.parent != self._root
            or resolved != destination
        ):
            raise ValueError("branch path is not a provider-owned directory")
        quarantine = self._root / f".oxidelift-removing-{uuid.uuid4().hex}"
        destination.rename(quarantine)
        shutil.rmtree(quarantine)


class CowCleanupError(OxideLiftError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message, "COW_CLEANUP_FAILED", details, 5)


@contextmanager
def managed_branch(
    provider: CowProvider,
    *,
    source: str,
    ttl_seconds: int = 900,
) -> Iterator[CowBranch]:
    """Create one CoW branch and always try to destroy it before returning."""
    ensure_lifecycle_ttl(provider.name, ttl_seconds)
    branch = provider.create_branch(source, ttl_seconds)
    body_error: BaseException | None = None
    try:
        yield branch
    except BaseException as exc:
        body_error = exc
        raise
    finally:
        try:
            provider.destroy_branch(branch)
        except BaseException as cleanup_error:
            if body_error is None:
                raise CowCleanupError(
                    "copy-on-write branch cleanup failed",
                    provider=provider.name,
                    branch_id=branch.branch_id,
                ) from cleanup_error
            body_error.add_note(
                "OxideLift could not confirm cleanup of CoW branch "
                f"{branch.branch_id!r} from provider {provider.name!r}"
            )


T = TypeVar("T")


def with_branch(
    provider: CowProvider,
    *,
    source: str,
    operation: Callable[[Mapping[str, str]], T],
    ttl_seconds: int = 900,
) -> T:
    """Run an operation with a narrowly scoped candidate-safe endpoint."""
    with managed_branch(provider, source=source, ttl_seconds=ttl_seconds) as branch:
        return operation(candidate_endpoint_env(provider.name, branch.endpoint))
