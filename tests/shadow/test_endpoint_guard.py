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
    endpoint = "/tmp/oxidelift-shadow-0123456789abcdef"
    assert candidate_endpoint_env("local", endpoint) == {ENDPOINT_ENV: endpoint}


@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://user:password@db.example.invalid/app",
        "postgresql://user@db.example.invalid/app",
        "postgresql://db.example.invalid/app?sslpassword=secret",
        "postgresql://db.example.invalid/app#credential",
    ],
)
def test_hosted_endpoint_refuses_userinfo_and_credential_material(endpoint: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        ensure_endpoint_safe("neon", endpoint)
    assert endpoint not in str(raised.value)
    assert endpoint not in repr(raised.value)


def test_hosted_endpoint_without_credentials_is_accepted() -> None:
    endpoint = "postgresql://ep-example.us-east-2.aws.neon.tech/appdb?sslmode=require"
    assert candidate_endpoint_env("neon", endpoint) == {ENDPOINT_ENV: endpoint}


@pytest.mark.parametrize(
    "endpoint",
    [
        "postgresql://db.example.invalid/app\nOXIDELIFT_NEON_API_KEY=marker",
        "postgresql://db.example.invalid/app name",
        "postgresql://db.example.invalid/app\x00tail",
        "x" * 513,
    ],
)
def test_candidate_endpoint_refuses_injection_and_oversized_values(endpoint: str) -> None:
    with pytest.raises(ConfigurationError):
        ensure_endpoint_safe("neon", endpoint)


def test_unknown_provider_fails_closed() -> None:
    with pytest.raises(ConfigurationError, match="not registered"):
        ensure_endpoint_safe("fake", "postgresql://db.example.invalid/app")
