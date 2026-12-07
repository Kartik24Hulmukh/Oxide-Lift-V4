"""Copy-on-write database branch lifecycle contracts.

Real provider connectors are deliberately separate from replay handlers. The
candidate never receives provider credentials. The coordinator guarantees a
branch-destroy attempt on success, failure and cancellation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol, TypeVar

from oxidelift.errors import OxideLiftError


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


class CowCleanupError(OxideLiftError):
    def __init__(self, message: str, **details: object) -> None:
        super().__init__(message, "COW_CLEANUP_FAILED", dict(details), 5)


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
            if hasattr(body_error, "add_note"):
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
