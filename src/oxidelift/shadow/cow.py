"""Copy-on-write database branch lifecycle contracts.

Real provider connectors are deliberately separate from replay handlers. The
candidate never receives provider credentials. The coordinator guarantees a
branch-destroy attempt on success, failure and cancellation.
"""

from __future__ import annotations

import os
import re
import shutil
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Protocol, TypeVar

from oxidelift.errors import OxideLiftError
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
        self._root = root.expanduser().resolve()
        self._source_root = source_root.expanduser().resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    @property
    def name(self) -> str:
        return "local-filesystem"

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        if not 30 <= ttl_seconds <= 3600:
            raise ValueError("ttl_seconds must be between 30 and 3600")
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
        if not self._source_root.is_dir():
            raise ValueError("configured source root does not exist")
        source_path = ensure_within(
            self._source_root, self._source_root.joinpath(*relative.parts)
        )
        if not source_path.is_dir():
            raise ValueError("source must be a directory")
        if self._root == source_path or self._root in source_path.parents:
            raise ValueError("provider root cannot be inside the source directory")
        self._validate_symlinks(source_path)
        branch_id = f"branch-{uuid.uuid4().hex}"
        destination = self._root / branch_id
        destination.mkdir()
        try:
            shutil.copytree(source_path, destination, dirs_exist_ok=True, symlinks=True)
        except BaseException as exc:
            try:
                shutil.rmtree(destination)
            except OSError as cleanup_error:
                raise CowCleanupError(
                    "local copy-on-write branch cleanup failed", branch_id=branch_id
                ) from cleanup_error
            raise exc
        return CowBranch(self.name, branch_id, str(destination.resolve()))

    def _validate_symlinks(self, source: Path) -> None:
        try:
            for path in source.rglob("*"):
                if not path.is_symlink():
                    continue
                target = Path(os.readlink(path))
                if target.is_absolute() or PureWindowsPath(str(target)).drive:
                    raise ValueError("source contains a symlink that escapes the branch")
                resolved = path.resolve(strict=True)
                ensure_within(source, resolved)
        except (OSError, RuntimeError) as exc:
            raise ValueError("source contains an invalid or escaping symlink") from exc

    def destroy_branch(self, branch: CowBranch) -> None:
        if (
            branch.provider != self.name
            or re.fullmatch(r"branch-[0-9a-f]{32}", branch.branch_id) is None
        ):
            raise ValueError("branch does not belong to this local provider")
        destination = self._root / branch.branch_id
        try:
            resolved = ensure_within(self._root, destination)
        except (OSError, ValueError) as exc:
            raise ValueError("branch path escapes provider root") from exc
        if resolved == self._root or resolved != destination or destination.is_symlink():
            raise ValueError("branch path is not a provider-owned directory")
        shutil.rmtree(resolved)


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
    if not 30 <= ttl_seconds <= 3600:
        raise ValueError("ttl_seconds must be between 30 and 3600")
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
    """Run an operation with a narrowly scoped local proxy endpoint."""
    with managed_branch(provider, source=source, ttl_seconds=ttl_seconds) as branch:
        return operation({"OXIDELIFT_COW_ENDPOINT": branch.endpoint})
