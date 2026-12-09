"""The Neon annex records verified vendor scope but the connector stays refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.errors import ConfigurationError
from oxidelift.shadow.provider_policy import DOCUMENT, ensure_connector_permitted, scope_for

ROOT = Path(__file__).resolve().parents[2]


def test_neon_annex_records_verified_vendor_scope() -> None:
    text = (ROOT / DOCUMENT).read_text(encoding="utf-8")
    assert "project-scoped API key" in text
    assert "POST /projects/{project_id}/branches" in text
    assert "GET /projects/{project_id}/connection_uri" in text
    assert "DELETE /projects/{project_id}/branches/{branch_id}" in text
    assert "must not automatically retry" in text
    assert "https://neon.com/docs/manage/api-keys" in text
    assert "https://neon.com/docs/guides/branch-expiration" in text


def test_neon_annex_anchor_matches_registry() -> None:
    scope = scope_for("neon")
    anchor = scope.documented_in.split("#", 1)[1]
    assert anchor == "annex-b-neon-verification-recorded-connector-still-refused"
    text = (ROOT / DOCUMENT).read_text(encoding="utf-8")
    assert "### Annex B: Neon (verification recorded, connector still refused)" in text


def test_neon_stays_refused_until_implementation_checklist_is_complete() -> None:
    scope = scope_for("neon")
    assert scope.status == "contract-only"
    assert not scope.connector_permitted
    assert scope.maximum_branch_ttl_seconds == 3600
    assert scope.maximum_concurrent_branches == 8
    assert "retry_ambiguous_mutation" in scope.forbidden_operations
    assert scope.open_verification_items == (
        "provider test double must prove cleanup on success failure and cancellation",
        "candidate environment and persisted evidence leak tests are not implemented",
        "concurrency cap and orphan sweep are not implemented",
        "coordinator-owned local proxy for the candidate endpoint is not implemented (issue #111)",
    )
    with pytest.raises(ConfigurationError, match="connector is not permitted"):
        ensure_connector_permitted("neon")
