"""Regression tests for candidate copy-on-write endpoint handling."""

from __future__ import annotations

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.endpoint_guard import (
    ENDPOINT_ENV,
    candidate_endpoint_env,
    ensure_endpoint_safe,
)


def test_local_endpoint_is_a_plain_path() -> None:
    endpoint = "/srv/oxidelift/branches/oxidelift-shadow-0123456789abcdef"
    assert candidate_endpoint_env("local", endpoint) == {ENDPOINT_ENV: endpoint}


@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://user:password@db.example.invalid/app",
        "postgresql://user@db.example.invalid/app",
        "postgresql://db.example.invalid/app?sslpassword=secret",
        "postgresql://db.example.invalid/app#credential",
        "postgresql://user%40db.example.invalid/app",
        "postgresql://db.example.invalid/app?ssl%70assword=secret",
        "postgresql://db.example.invalid/app%2523secret",
    ],
)
def test_hosted_endpoint_refuses_userinfo_and_credential_material(endpoint: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        ensure_endpoint_safe("neon", endpoint)
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value)
    assert endpoint not in repr(raised.value.details)


def test_hosted_endpoint_without_credentials_is_accepted() -> None:
    endpoint = "postgresql://ep-example.us-east-2.aws.neon.tech/appdb?sslmode=require"
    assert candidate_endpoint_env("neon", endpoint) == {ENDPOINT_ENV: endpoint}


@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://db.example.invalid/app\nOXIDELIFT_NEON_API_KEY=marker",
        "postgresql://db.example.invalid/app%0aOXIDELIFT_NEON_API_KEY=marker",
        "postgresql://db.example.invalid/app name",
        "postgresql://db.example.invalid/app%20name",
        "postgresql://db.example.invalid/app\x00tail",
        "postgresql://db.example.invalid/app%00tail",
        "postgresql://db.example.invalid/app%GG",
        "x" * 513,
    ],
)
def test_candidate_endpoint_refuses_injection_and_oversized_values(endpoint: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        ensure_endpoint_safe("neon", endpoint)
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value.details)


def test_unregistered_provider_uses_strict_url_check() -> None:
    good = "postgresql://db.example.invalid/app?sslmode=require"
    assert candidate_endpoint_env("fake", good) == {ENDPOINT_ENV: good}
    with pytest.raises(ConfigurationError, match="user information"):
        ensure_endpoint_safe("fake", "postgresql://u:p@db.example.invalid/app")


def test_local_provider_refuses_url_valued_endpoint() -> None:
    with pytest.raises(ConfigurationError, match="URL"):
        ensure_endpoint_safe("local", "postgresql://db.example.invalid/app")


def test_empty_endpoint_and_provider_fail_closed() -> None:
    with pytest.raises(ConfigurationError):
        ensure_endpoint_safe("neon", "")
    with pytest.raises(ConfigurationError):
        ensure_endpoint_safe("", "postgresql://db.example.invalid/app")
