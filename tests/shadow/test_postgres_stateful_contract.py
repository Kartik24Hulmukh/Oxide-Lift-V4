"""Always-on contract checks for the PostgreSQL stateful replay proof.

These run without a database so the boundary cannot regress silently on a
machine or CI job that has no PostgreSQL service.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from .postgres_support import validate_identifier

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/stateful-replay-e2e.yml"
SCRIPT = ROOT / "scripts/run_stateful_replay_e2e.sh"
FIXTURES = ROOT / "tests/examples/postgres"
HANDLERS = (
    "reference_handler.py",
    "candidate_handler.py",
    "divergent_handler.py",
    "failing_handler.py",
    "slow_handler.py",
)
POSTGRES_IMAGE = (
    "postgres:16.6-alpine@"
    "sha256:1d04b9ba1d4996401f2552b51beda8187f175c0645c091e4781134fc9c9a3eef"
)


@pytest.mark.parametrize(
    "identifier",
    [
        "",
        "public",
        "untrusted_schema",
        "oxidelift_test_1234",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa; DROP SCHEMA public",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaa_role_extra",
        "OXIDELIFT_TEST_AAAAAAAAAAAAAAAAAAAAAAAA",
        "oxidelift_test_aaaaaaaaaaaaaaaaaaaaaaaz",
    ],
)
def test_destructive_identifiers_reject_unexpected_names(identifier: str) -> None:
    with pytest.raises(ValueError, match="invalid disposable"):
        validate_identifier(identifier)


@pytest.mark.parametrize(
    "identifier",
    [
        "oxidelift_test_0123456789abcdef01234567",
        "oxidelift_test_0123456789abcdef01234567_role",
    ],
)
def test_valid_identifiers_are_quoted(identifier: str) -> None:
    assert validate_identifier(identifier) == f'"{identifier}"'


def test_postgres_marker_is_registered() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    markers = config["tool"]["pytest"]["ini_options"]["markers"]
    assert any(marker.startswith("postgres:") for marker in markers)


def test_handlers_never_touch_a_database_or_the_network() -> None:
    forbidden = ("psycopg", "asyncpg", "psql", "socket", "requests", "urllib", "PG")
    for name in HANDLERS:
        source = (FIXTURES / name).read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in source, f"{name} must not reference {token}"


def test_fixture_seed_marker_is_fake_and_local() -> None:
    seed = (FIXTURES / "seed.sql").read_text(encoding="utf-8")
    assert "OXIDELIFT_FIXTURE_MARKER_7F3A9D" in seed
    assert "postgresql://" not in seed


def test_stateful_replay_workflow_is_pinned_private_and_bounded() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    script = SCRIPT.read_text(encoding="utf-8")
    actions = re.findall(r"uses: ([^#\s]+)@([0-9a-f]{40})", workflow)

    assert "workflow_dispatch:" in workflow
    assert '"tests/examples/postgres/**"' in workflow
    assert "permissions:\n  contents: read" in workflow
    assert "timeout-minutes: 20" in workflow
    assert f"image: {POSTGRES_IMAGE}" in workflow
    assert "POSTGRES_HOST_AUTH_METHOD" not in workflow
    assert "POSTGRES_PASSWORD: oxidelift-ci-only" in workflow
    assert "postgres:oxidelift-ci-only@127.0.0.1" in workflow
    assert "--health-cmd" in workflow
    assert "persist-credentials: false" in workflow
    assert len(actions) == 2
    assert "upload-artifact" not in workflow
    assert "secrets." not in workflow
    assert "detailed output suppressed" in script
    assert "set -euo pipefail" in script
