"""Hosted-provider lifecycle regression tests for the generic CoW helper."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.cow import CowBranch, managed_branch, with_branch
from oxidelift.shadow.provider_policy import REGISTRY, ProviderScope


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


def test_managed_branch_uses_provider_specific_ttl_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope = REGISTRY["aurora"]
    approved = ProviderScope(
        name=scope.name,
        status="connector-approved",
        documented_in=scope.documented_in,
        required_operations=scope.required_operations,
        forbidden_operations=scope.forbidden_operations,
        credential_env=scope.credential_env,
        maximum_branch_ttl_seconds=scope.maximum_branch_ttl_seconds,
        maximum_concurrent_branches=scope.maximum_concurrent_branches,
        open_verification_items=(),
    )
    monkeypatch.setitem(REGISTRY, "aurora", approved)
    provider = _HostedProvider("postgresql://db.example.invalid/app?sslmode=require")

    with managed_branch(provider, source="source", ttl_seconds=7200):
        pass

    assert provider.created_ttls == [7200]
    assert provider.destroyed == ["opaque-branch-id"]


def test_managed_branch_refuses_ttl_above_provider_limit_before_create() -> None:
    provider = _HostedProvider("postgresql://db.example.invalid/app")
    with pytest.raises(ConfigurationError, match="maximum is 7200"):
        with managed_branch(provider, source="source", ttl_seconds=7201):
            pass
    assert provider.created_ttls == []


def test_with_branch_refuses_credential_bearing_endpoint_but_cleans_up() -> None:
    provider = _HostedProvider("postgresql://user:password@db.example.invalid/app")
    called = False

    def operation(environment: Mapping[str, str]) -> Any:
        nonlocal called
        called = True
        return environment

    with pytest.raises(ConfigurationError, match="user information"):
        with_branch(provider, source="source", operation=operation)

    assert called is False
    assert provider.destroyed == ["opaque-branch-id"]
