from __future__ import annotations

import re
from pathlib import Path

import pytest

from .postgres_support import PostgresFixture

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "identifier",
    [
        "untrusted_schema",
        "oxidelift_test_1234",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa; DROP SCHEMA public",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa_role_extra",
    ],
)
def test_destructive_identifiers_reject_unexpected_names(identifier: str) -> None:
    with pytest.raises(ValueError, match="invalid disposable"):
        PostgresFixture._validate_identifier(identifier)


def test_stateful_replay_workflow_is_pinned_private_and_bounded() -> None:
    workflow = (ROOT / ".github/workflows/stateful-replay-e2e.yml").read_text(
        encoding="utf-8"
    )
    script = (ROOT / "scripts/run_stateful_replay_e2e.sh").read_text(encoding="utf-8")
    actions = re.findall(r"uses: ([^#\s]+)@([0-9a-f]{40})", workflow)

    assert "workflow_dispatch:" in workflow
    assert '"tests/examples/postgres/**"' in workflow
    assert "permissions:\n  contents: read" in workflow
    assert "timeout-minutes: 20" in workflow
    assert "image: postgres:16.6-alpine" in workflow
    assert "--health-cmd" in workflow
    assert "persist-credentials: false" in workflow
    assert "POSTGRES_HOST_AUTH_METHOD: trust" in workflow
    assert len(actions) == 2
    assert "upload-artifact" not in workflow
    assert "secrets." not in workflow
    assert "detailed output suppressed" in script
