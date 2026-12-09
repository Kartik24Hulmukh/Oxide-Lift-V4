from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SETUP_PYTHON = re.compile(r"uses:\s*actions/setup-python@[0-9a-f]{40}\b")
PYTHON_CALL = re.compile(r"(?m)^\s*(?:-\s*)?(?:run:\s*)?python\s")


def _jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


def test_release_jobs_pin_python_before_invoking_it() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    assert "metadata" in jobs
    for name, body in jobs.items():
        call = PYTHON_CALL.search(body)
        if call is None:
            continue
        setup = SETUP_PYTHON.search(body)
        assert setup is not None, f"release job {name!r} runs python without setup-python"
        assert setup.start() < call.start(), (
            f"release job {name!r} runs python before pinning it"
        )


def test_release_metadata_job_runs_the_validator() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    assert "scripts/validate_release_metadata.py" in jobs["metadata"]


def test_tagged_commit_reruns_phase_two_release_gates() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    assert {
        "metadata",
        "test",
        "rust-e2e",
        "supply-chain",
        "collector",
        "evidence",
        "build",
        "smoke",
        "publish",
    }.issubset(jobs)
    assert "collector/Cargo.lock" in jobs["collector"]
    assert "cargo deny" in jobs["collector"]
    assert "run_shadow_e2e.sh" in jobs["evidence"]
    assert "run_stateful_replay_e2e.sh" in jobs["evidence"]
    assert "run_benchmarks.py" in jobs["evidence"]
    assert "twine check" in jobs["build"]
    assert "smoke_test_distribution.py --validate-only" in jobs["build"]
    assert "smoke_test_distribution.py --skip-validation" in jobs["smoke"]


def test_publish_requires_all_release_blocking_jobs() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    publish = jobs["publish"]
    needs = re.search(r"(?m)^    needs: \[([^]]+)]$", publish)
    assert needs is not None
    required = {
        "metadata",
        "test",
        "rust-e2e",
        "supply-chain",
        "collector",
        "evidence",
        "build",
        "smoke",
    }
    assert {item.strip() for item in needs.group(1).split(",")} == required


def test_all_release_gate_jobs_checkout_the_requested_tag() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    for name in (
        "metadata",
        "test",
        "rust-e2e",
        "supply-chain",
        "collector",
        "evidence",
        "build",
        "smoke",
        "publish",
    ):
        assert "ref: ${{ env.RELEASE_TAG }}" in jobs[name], name
