from __future__ import annotations

import os

import pytest

from oxidelift.shadow.providers.neon import NeonCowProvider

_ENABLED = os.environ.get("OXIDELIFT_NEON_INTEGRATION") == "1"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not _ENABLED, reason="opt-in Neon integration test is disabled"),
]


def _csv_environment(name: str) -> tuple[str, ...]:
    return tuple(value.strip() for value in os.environ.get(name, "").split(",") if value.strip())


def test_neon_branch_is_deleted_after_live_integration() -> None:
    provider = NeonCowProvider(
        api_base_url=os.environ["OXIDELIFT_NEON_API_BASE_URL"],
        project_id=os.environ["OXIDELIFT_NEON_PROJECT_ID"],
        parent_branch_id=os.environ["OXIDELIFT_NEON_PARENT_BRANCH_ID"],
        database=os.environ["OXIDELIFT_NEON_DATABASE"],
        role=os.environ["OXIDELIFT_NEON_ROLE"],
        allowed_endpoint_hosts=_csv_environment("OXIDELIFT_NEON_ENDPOINT_HOSTS"),
        allowed_endpoint_suffixes=_csv_environment("OXIDELIFT_NEON_ENDPOINT_SUFFIXES"),
        credential_env_var="OXIDELIFT_NEON_API_TOKEN",
    )
    branch = None
    try:
        branch = provider.create_branch(
            os.environ["OXIDELIFT_NEON_PARENT_BRANCH_ID"],
            ttl_seconds=300,
        )
        assert branch.provider == "neon"
        assert "@" not in branch.endpoint
        assert "password" not in branch.endpoint.lower()
    finally:
        if branch is not None:
            try:
                provider.destroy_branch(branch)
            except Exception:
                pytest.fail("Neon integration branch cleanup failed")
