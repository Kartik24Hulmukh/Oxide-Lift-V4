from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow import cow
from oxidelift.shadow.cow import (
    CowBranch,
    CowCleanupError,
    LocalCowProvider,
    managed_branch,
    with_branch,
)
from oxidelift.shadow.provider_policy import BRANCH_PREFIX


class _Provider:
    """A minimal double for a registered hosted provider.

    Uses a registered provider name (``neon``) so lifecycle TTL validation
    reads the real registry ceiling. Issue #111 refuses hosted providers at
    the candidate boundary, so ``with_branch`` must reject this double before
    any operation runs.
    """

    def __init__(self, fail_destroy: bool = False) -> None:
        self.name = "neon"
        self.created: list[str] = []
        self.destroyed: list[str] = []
        self._fail_destroy = fail_destroy

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        branch = CowBranch(
            "neon", f"branch-{len(self.created)}", "postgres://local/proxy"
        )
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
    with pytest.raises(RuntimeError, match="boom"), managed_branch(
        provider, source="main"
    ):
        raise RuntimeError("boom")
    assert provider.destroyed == provider.created


def test_cleanup_failure_is_surfaced() -> None:
    provider = _Provider(fail_destroy=True)
    with pytest.raises(CowCleanupError), managed_branch(provider, source="main"):
        pass


def test_with_branch_refuses_hosted_providers_before_candidate_launch() -> None:
    """Issue #111: hosted providers must not expose an endpoint to the candidate.

    ``with_branch`` must raise before ``operation`` is called, and the branch
    created for the attempt must still be destroyed.
    """
    provider = _Provider()
    captured: dict[str, str] = {}

    def operation(env: dict[str, str]) -> str:
        captured.update(env)
        return "done"

    with pytest.raises(ConfigurationError, match="hosted copy-on-write"):
        with_branch(provider, source="main", operation=operation)
    assert captured == {}
    assert provider.destroyed == provider.created


def test_out_of_contract_ttl_is_rejected() -> None:
    provider = _Provider()
    with pytest.raises(ConfigurationError, match="branch ttl"), managed_branch(
        provider, source="main", ttl_seconds=10000
    ):
        pass
    assert provider.created == []


def _local_provider(tmp_path: Path) -> tuple[LocalCowProvider, Path]:
    source_root = tmp_path / "sources"
    source = source_root / "database"
    source.mkdir(parents=True)
    (source / "seed.sql").write_text("CREATE TABLE sample;\n", encoding="utf-8")
    return LocalCowProvider(tmp_path / "branches", source_root), source


def test_local_provider_copies_to_unique_local_branches_and_destroys(
    tmp_path: Path,
) -> None:
    provider, source = _local_provider(tmp_path)
    with managed_branch(provider, source="database") as first:
        with managed_branch(provider, source="database") as second:
            assert first.branch_id != second.branch_id
            assert first.branch_id.startswith(BRANCH_PREFIX)
            assert first.provider == "local"
            assert Path(first.endpoint).is_absolute()
            first_path = Path(first.endpoint)
            second_path = Path(second.endpoint)
            assert (first_path / "seed.sql").read_text(encoding="utf-8") == (
                source / "seed.sql"
            ).read_text(encoding="utf-8")
            assert (second_path / "seed.sql").is_file()
        assert not second_path.exists()
    assert not first_path.exists()


def test_local_provider_candidate_env_contains_only_endpoint(
    tmp_path: Path,
) -> None:
    """The ``local`` provider is the only one allowed to reach the candidate.

    Proves the positive half of issue #111: a permitted provider still passes
    through exactly one variable, the endpoint path.
    """
    provider, _ = _local_provider(tmp_path)
    captured: dict[str, str] = {}

    def operation(env: dict[str, str]) -> str:
        captured.update(env)
        return "done"

    assert with_branch(provider, source="database", operation=operation) == "done"
    assert set(captured) == {"OXIDELIFT_COW_ENDPOINT"}
    assert Path(captured["OXIDELIFT_COW_ENDPOINT"]).is_absolute()


def test_local_provider_cleans_up_after_operation_failure(tmp_path: Path) -> None:
    provider, _ = _local_provider(tmp_path)
    with pytest.raises(RuntimeError, match="operation failed"), managed_branch(
        provider, source="database"
    ) as branch:
        branch_path = Path(branch.endpoint)
        raise RuntimeError("operation failed")
    assert not branch_path.exists()


@pytest.mark.parametrize("source_kind", ["traversal", "absolute", "windows"])
def test_local_provider_rejects_source_escape(
    tmp_path: Path, source_kind: str
) -> None:
    provider, _ = _local_provider(tmp_path)
    source = {
        "traversal": "../outside",
        "absolute": str(tmp_path.parent / "outside"),
        "windows": "C:\\outside",
    }[source_kind]
    with pytest.raises(ValueError, match="safe relative"):
        provider.create_branch(source, 900)


def test_local_provider_rejects_symlink_escape(tmp_path: Path) -> None:
    provider, source = _local_provider(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    try:
        (source / "escape").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not supported")
    with pytest.raises(ValueError, match="symlink"):
        provider.create_branch("database", 900)


def test_local_provider_rejects_destroying_outside_branch(tmp_path: Path) -> None:
    provider, _ = _local_provider(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    branch = CowBranch(provider.name, "../outside", outside.as_uri())
    with pytest.raises(ValueError, match="does not belong"):
        provider.destroy_branch(branch)
    assert outside.is_dir()


def test_local_provider_surfaces_cleanup_failure(
    tmp_path: Path, monkeypatch
) -> None:
    provider, _ = _local_provider(tmp_path)
    original_rmtree = cow.shutil.rmtree

    def fail_rmtree(path: Path) -> None:
        raise OSError("denied")

    with monkeypatch.context() as patch:
        patch.setattr(cow.shutil, "rmtree", fail_rmtree)
        with pytest.raises(CowCleanupError), managed_branch(
            provider, source="database"
        ):
            pass
    remaining = next((tmp_path / "branches").iterdir())
    original_rmtree(remaining)
