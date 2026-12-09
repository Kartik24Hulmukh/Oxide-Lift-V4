"""Keep documented branch-protection checks aligned with workflows that always run."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
RELEASE_DOC = ROOT / "docs" / "RELEASE.md"
THREAT_MODEL = ROOT / "docs" / "THREAT_MODEL.md"
JOB_NAME = re.compile(r"(?m)^    name:\s*(.+?)\s*$")
REQUIRED_LINE = re.compile(r"(?m)^- Protect `main`; require (.+)$")
CHECK_NAME = re.compile(r"`([^`]+)`")
EXPECTED_REQUIRED = {
    "test",
    "repo-hygiene",
    "rust-e2e",
    "supply-chain",
    "secret-scan",
    "collector-checks",
    "shadow-e2e",
    "build-once-and-smoke",
    "required-evidence",
    "release-readiness",
}


def _pull_request_block(text: str) -> list[str] | None:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.rstrip() == "  pull_request:":
            block: list[str] = []
            for follow in lines[index + 1 :]:
                if follow.strip() and not follow.startswith("    "):
                    break
                block.append(follow)
            return block
    return None


def _job_names(text: str) -> set[str]:
    return {match.split(" (", 1)[0] for match in JOB_NAME.findall(text)}


def _pull_request_jobs(*, path_filtered: bool) -> set[str]:
    names: set[str] = set()
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        block = _pull_request_block(text)
        if block is None:
            continue
        filtered = any(
            line.strip().startswith(("paths:", "paths-ignore:")) for line in block
        )
        if filtered == path_filtered:
            names |= _job_names(text)
    return names


def _documented_required_checks() -> set[str]:
    match = REQUIRED_LINE.search(RELEASE_DOC.read_text(encoding="utf-8"))
    assert match is not None, "docs/RELEASE.md must list the required main checks"
    return set(CHECK_NAME.findall(match.group(1)))


def test_documented_required_checks_are_the_reviewed_set() -> None:
    assert _documented_required_checks() == EXPECTED_REQUIRED


def test_every_required_check_runs_on_every_pull_request() -> None:
    always_running = _pull_request_jobs(path_filtered=False)
    missing = _documented_required_checks() - always_running
    assert not missing, f"required checks without an unfiltered workflow: {sorted(missing)}"


def test_path_filtered_checks_are_never_required() -> None:
    filtered = _pull_request_jobs(path_filtered=True)
    assert "postgres-replay" in filtered
    assert not (_documented_required_checks() & filtered)


def test_required_evidence_carries_the_postgres_proof() -> None:
    text = (WORKFLOWS / "release-readiness.yml").read_text(encoding="utf-8")
    assert "scripts/run_stateful_replay_e2e.sh" in text
    assert "scripts/run_shadow_e2e.sh" in text
    assert "scripts/run_benchmarks.py" in text


def test_threat_model_covers_phase_two_boundaries() -> None:
    text = THREAT_MODEL.read_text(encoding="utf-8")
    for heading in (
        "## Phase 1",
        "## Phase 2",
        "### Phase 2 trust boundaries",
        "### Phase 2 controls",
        "### Phase 2 residual risks",
    ):
        assert heading in text, heading
    for boundary in (
        "shadow capture",
        "copy-on-write",
        "proxy socket",
        "canary",
        "collector",
        "state diff",
    ):
        assert boundary in text.lower(), boundary
