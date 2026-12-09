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
    # aurora's registered scope allows up to 7200s. ensure_lifecycle_ttl checks
    # bounds via the registry and does not require the connector to be approved,
    # so no registry promotion is needed to prove the provider-specific limit.
    provider = _HostedProvider("postgresql://db.example.invalid/app?sslmode=require")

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


def test_with_branch_refuses_credential_bearing_endpoint_but_cleans_up() -> None:
    # Userinfo without a credential keyword so the refusal is the user-information
    # path; a password-shaped endpoint would be caught earlier as credential text.
    provider = _HostedProvider("postgresql://u:p@db.example.invalid/app")
    called = False

    def operation(environment: Mapping[str, str]) -> Any:
        nonlocal called
        called = True
        return environment

    with pytest.raises(ConfigurationError, match="user information"):
        with_branch(provider, source="source", operation=operation)

    assert called is False
    assert provider.destroyed == ["opaque-branch-id"]
