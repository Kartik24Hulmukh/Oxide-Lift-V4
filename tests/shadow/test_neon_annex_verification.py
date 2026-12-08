from __future__ import annotations

from pathlib import Path

from oxidelift.shadow.provider_policy import ensure_connector_permitted, scope_for


ROOT = Path(__file__).resolve().parents[2]


def test_neon_annex_records_verified_vendor_scope() -> None:
    text = (ROOT / "docs" / "COW_PROVIDERS.md").read_text(encoding="utf-8")
    assert "project-scoped API key" in text
    assert "POST /projects/{project_id}/branches" in text
    assert "GET /projects/{project_id}/connection_uri" in text
    assert "DELETE /projects/{project_id}/branches/{branch_id}" in text
    assert "must not automatically retry" in text
    assert "https://neon.com/docs/manage/api-keys" in text
    assert "https://neon.com/docs/guides/branch-expiration" in text


def test_neon_stays_refused_until_implementation_checklist_is_complete() -> None:
    scope = scope_for("neon")
    assert scope.status == "contract-only"
    assert not scope.connector_permitted
    assert scope.maximum_branch_ttl_seconds == 3600
    assert scope.maximum_concurrent_branches == 8
    assert scope.open_verification_items == (
        "provider test double must prove cleanup on success failure and cancellation",
        "candidate environment and persisted evidence leak tests are not implemented",
        "concurrency cap and orphan sweep are not implemented",
    )
    try:
        ensure_connector_permitted("neon")
    except Exception as exc:
        assert "connector is not permitted" in str(exc)
    else:
        raise AssertionError("Neon connector unexpectedly permitted")
