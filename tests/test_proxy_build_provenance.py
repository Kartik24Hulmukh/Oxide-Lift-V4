"""Keep the reproducible proxy build aligned with the fail-closed launch gate."""

from __future__ import annotations

import re
from pathlib import Path

from oxidelift.shadow.proxy_backend import APPROVED_PROXY

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_proxy_binary.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "proxy-build.yml"
SHELL_CONSTANT = r'(?m)^readonly {name}="([^"]+)"'


def _shell_constant(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(SHELL_CONSTANT.format(name=name), text)
    assert match is not None, f"{name} must be a readonly constant in the build script"
    return match.group(1)


def test_build_script_pins_the_approved_source_digest() -> None:
    assert APPROVED_PROXY is not None
    assert _shell_constant("SOURCE_SHA256") == APPROVED_PROXY.source_tarball_sha256


def test_build_script_pins_the_approved_minimum_version() -> None:
    assert APPROVED_PROXY is not None
    expected = ".".join(str(part) for part in APPROVED_PROXY.min_version)
    assert _shell_constant("PGBOUNCER_VERSION") == expected


def test_build_script_verifies_source_before_extraction() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    verify = text.index('if [ "${actual_source_sha}" != "${SOURCE_SHA256}" ]')
    extract = text.index("tar --extract")
    assert verify < extract


def test_build_script_fetches_only_over_https() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert _shell_constant("SOURCE_URL").startswith("https://")
    assert "--proto '=https'" in text


def test_build_script_never_edits_the_registry() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "proxy_backend.py" not in text.replace(
        "src/oxidelift/shadow/proxy_backend.py and", ""
    )
    assert "sed " not in text
    assert "git commit" not in text


def test_build_workflow_is_manual_read_only_and_secret_free() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "workflow_dispatch:" in text
    assert "pull_request" not in text
    assert "push:" not in text
    assert "schedule:" not in text
    assert "secrets." not in text
    assert "contents: write" not in text
    assert "persist-credentials: false" in text


def test_build_workflow_requires_two_matching_builds() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "proxy-build-reproducible" in text
    assert "needs: build" in text
    assert "fewer than two build evidence files" in text
    assert "builds produced different executables" in text
