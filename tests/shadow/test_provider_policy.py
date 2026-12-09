"""Regression tests for the copy-on-write provider credential-scope policy."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.provider_policy import (
    BRANCH_PREFIX,
    DOCUMENT,
    REGISTRY,
    candidate_environment,
    credential_leak_report,
    document_anchor,
    ensure_branch_name,
    ensure_branch_ttl,
    ensure_connector_permitted,
    ensure_lifecycle_ttl,
    provider_names,
    scope_for,
)

ROOT = Path(__file__).resolve().parents[2]


def _heading_anchors(text: str) -> set[str]:
    """GitHub-style anchors for every markdown heading in ``text``."""
    anchors: set[str] = set()
    for line in text.splitlines():
        if not line.startswith("#"):
            continue
        title = line.lstrip("#").strip().lower()
        slug = re.sub(r"[^a-z0-9 -]", "", title).replace(" ", "-")
        if slug:
            anchors.add(slug)
    return anchors


def test_contract_document_exists_and_names_every_provider() -> None:
    text = (ROOT / DOCUMENT).read_text(encoding="utf-8")
    for name in provider_names():
        assert name in text


def test_every_provider_annex_anchor_resolves_to_a_real_heading() -> None:
    anchors = _heading_anchors((ROOT / DOCUMENT).read_text(encoding="utf-8"))
    for name in provider_names():
        assert document_anchor(name) in anchors, name


def test_remote_providers_are_refused_until_documented_and_approved() -> None:
    for name in ("neon", "aurora"):
        with pytest.raises(ConfigurationError):
            ensure_connector_permitted(name)


def test_local_provider_is_permitted() -> None:
    scope = ensure_connector_permitted("local")
    assert scope.credential_env == ()
    assert scope.connector_permitted is True


def test_unknown_provider_is_refused() -> None:
    with pytest.raises(ConfigurationError):
        scope_for("definitely-not-a-provider")


def test_open_verification_items_block_approval_even_if_status_changes() -> None:
    for name in ("neon", "aurora"):
        scope = scope_for(name)
        promoted = type(scope)(
            name=scope.name,
            status="connector-approved",
            documented_in=scope.documented_in,
            required_operations=scope.required_operations,
            forbidden_operations=scope.forbidden_operations,
            credential_env=scope.credential_env,
            maximum_branch_ttl_seconds=scope.maximum_branch_ttl_seconds,
            maximum_concurrent_branches=scope.maximum_concurrent_branches,
            open_verification_items=scope.open_verification_items,
        )
        assert promoted.connector_permitted is False


def test_required_and_forbidden_operations_never_overlap() -> None:
    for scope in REGISTRY.values():
        assert not set(scope.required_operations) & set(scope.forbidden_operations)
        assert scope.maximum_branch_ttl_seconds > 0
        assert scope.maximum_concurrent_branches > 0
        assert scope.documented_in.startswith(DOCUMENT)


def test_hosted_providers_must_reconcile_rather_than_blind_retry() -> None:
    # An ambiguous create/delete retried blindly can orphan or double-create a
    # branch, so every hosted provider sweeps its own prefixed resources.
    for name in ("neon", "aurora"):
        scope = scope_for(name)
        assert "retry_ambiguous_mutation" in scope.forbidden_operations
        assert any(
            operation.startswith("reconcile_or_sweep_own_prefixed")
            for operation in scope.required_operations
        ), name


def test_aurora_concurrency_cap_stays_below_the_copy_on_write_clone_limit() -> None:
    # Beyond 15 clones of one source, Aurora silently produces a full copy.
    assert scope_for("aurora").maximum_concurrent_branches < 15


def test_branch_ttl_is_bounded_per_provider() -> None:
    assert ensure_branch_ttl("local", 60) == 60
    with pytest.raises(ConfigurationError):
        ensure_branch_ttl("local", 0)
    with pytest.raises(ConfigurationError):
        ensure_branch_ttl("local", 10_000)


def test_lifecycle_ttl_uses_provider_ceiling_and_conservative_test_fallback() -> None:
    assert ensure_lifecycle_ttl("aurora", 7200) == 7200
    assert ensure_lifecycle_ttl("fake-test-provider", 3600) == 3600
    with pytest.raises(ConfigurationError, match="between 1 and 7200"):
        ensure_lifecycle_ttl("aurora", 7201)
    with pytest.raises(ConfigurationError, match="between 1 and 3600"):
        ensure_lifecycle_ttl("fake-test-provider", 3601)


def test_branch_names_must_be_sweepable() -> None:
    assert ensure_branch_name(f"{BRANCH_PREFIX}abc123") == f"{BRANCH_PREFIX}abc123"
    with pytest.raises(ConfigurationError):
        ensure_branch_name("production")
    with pytest.raises(ConfigurationError):
        ensure_branch_name(BRANCH_PREFIX)


def test_candidate_environment_strips_every_credential_shaped_variable() -> None:
    environ = {
        "PATH": "/usr/bin",
        "LANG": "C.UTF-8",
        "OXIDELIFT_NEON_API_KEY": "nk_live_example",
        "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE",
        "AWS_SECRET_ACCESS_KEY": "secret",
        "AWS_SESSION_TOKEN": "token",
        "DATABASE_URL": "postgres://user:pw@host/db",
        "PGPASSWORD": "pw",
        "MY_SERVICE_TOKEN": "t",
        "SOME_PASSWORD": "p",
    }
    sanitized = candidate_environment(environ)
    assert sanitized == {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
    assert credential_leak_report(sanitized) == ()
    assert "OXIDELIFT_NEON_API_KEY" in credential_leak_report(environ)


def test_candidate_environment_keeps_ordinary_variables() -> None:
    environ = {"PATH": "/usr/bin", "HOME": "/home/runner", "TZ": "UTC"}
    assert candidate_environment(environ) == environ
