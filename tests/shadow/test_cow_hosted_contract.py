"""Hosted-provider lifecycle regression tests for the generic CoW helper."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.cow import CowBranch, managed_branch, with_branch


class _HostedProvider:
    name = "aurora"

    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint
        self.created_ttls: list[int] = []
        self.destroyed: list[str] = []

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        self.created_ttls.append(ttl_seconds)
        return CowBranch(self.name, "opaque-branch-id", self.endpoint)

    def destroy_branch(self, branch: CowBranch) -> None:
        self.destroyed.append(branch.branch_id)


def test_managed_branch_uses_provider_specific_ttl_limit() -> None:
    # aurora's registered scope allows up to 7200s. Lifecycle TTL validation
    # reads the registry ceiling; no connector approval is required to prove
    # the provider-specific limit through ``managed_branch``.
    provider = _HostedProvider(
        "postgresql://db.example.invalid/app?sslmode=require"
    )

    with managed_branch(provider, source="source", ttl_seconds=7200):
        pass

    assert provider.created_ttls == [7200]
    assert provider.destroyed == ["opaque-branch-id"]


def test_managed_branch_refuses_ttl_above_provider_limit_before_create() -> None:
    provider = _HostedProvider("postgresql://db.example.invalid/app")
    with pytest.raises(ConfigurationError, match="between 1 and 7200"), managed_branch(
        provider, source="source", ttl_seconds=7201
    ):
        pass
    assert provider.created_ttls == []


@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://db.example.invalid/app?sslmode=require",
        "postgresql://ep-example.us-east-2.aws.neon.tech/appdb",
        "postgresql://user:password@db.example.invalid/app",
    ],
)
def test_with_branch_refuses_hosted_providers_but_cleans_up(endpoint: str) -> None:
    """Issue #111: no hosted provider may expose an endpoint to candidate code.

    The clean-URL case, the obviously-credential-bearing case and a neon-shaped
    host are all refused at the boundary. The branch created for the attempt is
    still destroyed so the cleanup contract holds.
    """
    provider = _HostedProvider(endpoint)
    called = False

    def operation(environment: Mapping[str, str]) -> Any:
        nonlocal called
        called = True
        return environment

    with pytest.raises(
        ConfigurationError, match="hosted copy-on-write"
    ) as raised:
        with_branch(provider, source="source", operation=operation)

    assert called is False
    assert provider.destroyed == ["opaque-branch-id"]
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value.details)
