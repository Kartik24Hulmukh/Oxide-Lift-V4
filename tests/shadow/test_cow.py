from __future__ import annotations

import pytest

from oxidelift.shadow.cow import CowBranch, CowCleanupError, managed_branch, with_branch


class _Provider:
    def __init__(self, fail_destroy: bool = False) -> None:
        self.name = "fake"
        self.created: list[str] = []
        self.destroyed: list[str] = []
        self._fail_destroy = fail_destroy

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        branch = CowBranch("fake", f"branch-{len(self.created)}", "postgres://local/proxy")
        self.created.append(branch.branch_id)
        return branch

    def destroy_branch(self, branch: CowBranch) -> None:
        if self._fail_destroy:
            raise RuntimeError("destroy failed")
        self.destroyed.append(branch.branch_id)


def test_branch_is_destroyed_on_success() -> None:
    provider = _Provider()
    with managed_branch(provider, source="main") as branch:
        assert branch.branch_id in provider.created
    assert provider.destroyed == provider.created


def test_branch_is_destroyed_on_failure() -> None:
    provider = _Provider()
    with pytest.raises(RuntimeError, match="boom"):
        with managed_branch(provider, source="main"):
            raise RuntimeError("boom")
    assert provider.destroyed == provider.created


def test_cleanup_failure_is_surfaced() -> None:
    provider = _Provider(fail_destroy=True)
    with pytest.raises(CowCleanupError):
        with managed_branch(provider, source="main"):
            pass


def test_candidate_receives_only_local_endpoint() -> None:
    provider = _Provider()
    captured: dict[str, str] = {}

    def operation(env: dict[str, str]) -> str:
        captured.update(env)
        return "done"

    assert with_branch(provider, source="main", operation=operation) == "done"
    assert set(captured) == {"OXIDELIFT_COW_ENDPOINT"}
    assert provider.destroyed == provider.created


def test_invalid_ttl_is_rejected() -> None:
    provider = _Provider()
    with pytest.raises(ValueError, match="ttl_seconds"):
        with managed_branch(provider, source="main", ttl_seconds=5):
            pass
