"""Regression tests for the candidate copy-on-write endpoint boundary.

Issue #111 refuses any non-``local`` provider at this boundary until a
coordinator-owned local proxy ships. These tests pin that contract and
assert the refusal never leaks the rejected endpoint value.
"""

from __future__ import annotations

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.endpoint_guard import (
    ENDPOINT_ENV,
    MAX_ENDPOINT_LENGTH,
    candidate_endpoint_env,
    ensure_endpoint_safe,
)


def test_local_endpoint_is_a_plain_path() -> None:
    endpoint = "/srv/oxidelift/branches/oxidelift-shadow-0123456789abcdef"
    assert candidate_endpoint_env("local", endpoint) == {ENDPOINT_ENV: endpoint}


@pytest.mark.parametrize(
    "provider",
    ["neon", "aurora", "fake", "supabase", "rds-proxy"],
)
@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://db.example.invalid/app?sslmode=require",
        "postgresql://ep-example.us-east-2.aws.neon.tech/appdb",
        "postgres://db.example.invalid:5432/app",
        "postgresql://user:password@db.example.invalid/app",
        "postgresql://db.example.invalid/app?sslpassword=secret",
        "postgresql://db.example.invalid/app#credential",
    ],
)
def test_hosted_and_unknown_providers_are_refused_at_the_boundary(
    provider: str, endpoint: str
) -> None:
    with pytest.raises(ConfigurationError) as raised:
        ensure_endpoint_safe(provider, endpoint)
    assert "hosted copy-on-write providers" in str(raised.value)
    assert "#111" in str(raised.value)
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value)
    assert endpoint not in repr(raised.value.details)


def test_candidate_env_refusal_does_not_leak_endpoint() -> None:
    endpoint = "postgresql://ep-example.us-east-2.aws.neon.tech/appdb"
    with pytest.raises(ConfigurationError) as raised:
        candidate_endpoint_env("neon", endpoint)
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value.details)


@pytest.mark.parametrize(
    "endpoint",
    [
        "/srv/branches/with spaces/x",
        "/srv/branches/with\ttab",
        "/srv/branches/with\x00null",
    ],
)
def test_local_endpoint_refuses_control_characters(endpoint: str) -> None:
    with pytest.raises(ConfigurationError, match="control characters"):
        ensure_endpoint_safe("local", endpoint)


def test_local_endpoint_refuses_oversized_value() -> None:
    oversized = "/srv/" + "x" * (MAX_ENDPOINT_LENGTH + 1)
    with pytest.raises(ConfigurationError, match="permitted length"):
        ensure_endpoint_safe("local", oversized)


def test_local_endpoint_refuses_url_valued_endpoint() -> None:
    with pytest.raises(ConfigurationError, match="must not be a URL"):
        ensure_endpoint_safe("local", "postgresql://db.example.invalid/app")


def test_local_endpoint_refuses_query_or_fragment() -> None:
    with pytest.raises(ConfigurationError, match="must not carry a query"):
        ensure_endpoint_safe("local", "/srv/branches/x?token=1")
    with pytest.raises(ConfigurationError, match="must not carry a query"):
        ensure_endpoint_safe("local", "/srv/branches/x#fragment")


def test_empty_endpoint_and_provider_fail_closed() -> None:
    with pytest.raises(ConfigurationError):
        ensure_endpoint_safe("local", "")
    with pytest.raises(ConfigurationError):
        ensure_endpoint_safe("", "/srv/branches/x")


def test_non_string_arguments_fail_closed() -> None:
    with pytest.raises(ConfigurationError, match="provider name"):
        ensure_endpoint_safe(None, "/srv/branches/x")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="endpoint must be"):
        ensure_endpoint_safe("local", 42)  # type: ignore[arg-type]
