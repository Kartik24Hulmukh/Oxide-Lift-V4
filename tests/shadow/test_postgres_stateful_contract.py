from __future__ import annotations

import re
from pathlib import Path

import pytest

from oxidelift.shadow.provider_policy import candidate_environment, credential_leak_report

from .postgres_support import PostgresFixture

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/stateful-replay-e2e.yml"


@pytest.mark.parametrize(
    "identifier",
    [
        "public",
        "oxidelift_test_1234",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa;DROP DATABASE postgres",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa_before_extra",
        "OXIDELIFT_TEST_aaaaaaaaaaaaaaaaaaaaaaaa",
    ],
)
def test_destructive_identifiers_reject_unexpected_names(identifier: str) -> None:
    with pytest.raises(ValueError, match="invalid disposable"):
        PostgresFixture.validate_identifier(identifier)


def test_candidate_environment_has_no_database_credentials() -> None:
    original = {
        "PATH": "/usr/bin",
        "LANG": "C.UTF-8",
        "OXIDELIFT_TEST_DATABASE_URL": "postgresql://postgres:secret@127.0.0.1/postgres",
        "PGPASSWORD": "secret",
        "DATABASE_URL": "postgresql://postgres:secret@127.0.0.1/postgres",
        "AWS_SESSION_TOKEN": "secret",
    }
    sanitized = PostgresFixture.worker_environment(original)
    assert sanitized == candidate_environment(original)
    assert sanitized == {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
    assert credential_leak_report(sanitized) == ()


def test_stateful_replay_workflow_is_immutable_private_and_bounded() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    actions = re.findall(r"uses: ([^#\s]+)@([0-9a-f]{40})", workflow)

    assert "workflow_dispatch:" in workflow
    assert "pull_request:" in workflow
    assert "permissions:\n  contents: read" in workflow
    assert "timeout-minutes: 20" in workflow
    assert (
        "image: postgres:16.6-alpine@sha256:"
        "1d04b9ba1d4996401f2552b51beda8187f175c0645c091e4781134fc9c9a3eef"
        in workflow
    )
    assert "POSTGRES_HOST_AUTH_METHOD" not in workflow
    assert "persist-credentials: false" in workflow
    assert "--health-retries 10" in workflow
    assert len(actions) == 2
    assert "upload-artifact" not in workflow
    assert "secrets." not in workflow
    assert "continue-on-error" not in workflow
