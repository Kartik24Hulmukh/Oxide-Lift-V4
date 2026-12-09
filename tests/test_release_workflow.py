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


def test_release_workflow_reruns_required_phase2_gates_on_the_tag() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    required = {
        "collector-checks": "./.github/workflows/collector.yml",
        "distribution-smoke": "./.github/workflows/distribution-smoke.yml",
        "release-readiness": "./.github/workflows/release-readiness.yml",
    }
    for job, workflow in required.items():
        body = jobs[job]
        assert "needs: metadata" in body
        assert f"uses: {workflow}" in body
        assert "checkout_ref:" in body
        assert "github.ref_name" in body
        assert "inputs.tag" in body

    for downstream in ("build", "publish"):
        body = jobs[downstream]
        for job in required:
            assert f"- {job}" in body


def test_release_direct_jobs_checkout_the_requested_tag() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    for name in (
        "metadata",
        "test",
        "rust-e2e",
        "supply-chain",
        "build",
        "smoke",
        "publish",
    ):
        assert "ref: ${{ env.RELEASE_TAG }}" in jobs[name], name
