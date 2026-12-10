"""Keep the reproducible proxy build aligned with the fail-closed launch gate."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from oxidelift.shadow.proxy_backend import APPROVED_PROXY

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_proxy_binary.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "proxy-build.yml"
SHELL_CONSTANT = r'(?m)^readonly {name}="([^"]+)"'
MUTATION_COMMANDS = ("sed -i", "git commit", "git push", "git add", "tee src/")
PINNED_BUILDER_IMAGE = "ubuntu-24.04"
EVIDENCE_WRITER_START = "<<'PY'\n"
EVIDENCE_WRITER_END = "\nPY\n"


def _shell_constant(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(SHELL_CONSTANT.format(name=name), text)
    assert match is not None, f"{name} must be a readonly constant in the build script"
    return match.group(1)


def _evidence_writer() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(EVIDENCE_WRITER_START) + len(EVIDENCE_WRITER_START)
    end = text.index(EVIDENCE_WRITER_END, start)
    return text[start:end]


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


def test_build_script_never_mutates_the_repository() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    for command in MUTATION_COMMANDS:
        assert command not in text, command


def test_build_script_never_assigns_to_a_readonly_name() -> None:
    """Bash refuses any later assignment, including a command-prefix one."""
    text = SCRIPT.read_text(encoding="utf-8")
    declared: dict[str, int] = {}
    for match in re.finditer(r"(?m)^readonly ([A-Za-z_][A-Za-z0-9_]*)", text):
        declared.setdefault(match.group(1), match.start())
    for match in re.finditer(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", text):
        name = match.group(1)
        assert name not in declared or match.start() < declared[name], name


def test_build_script_supplies_every_evidence_writer_input() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    keys = set(re.findall(r'env\["([A-Z_]+)"\]', _evidence_writer()))
    assert keys, "the evidence writer must read its inputs from the environment"
    for key in sorted(keys):
        supplied = re.search(rf"(?m)^(export )?{key}=", text)
        assert supplied is not None, key


def test_evidence_writer_emits_valid_json_for_hostile_version_text(
    tmp_path: Path,
) -> None:
    evidence_file = tmp_path / "proxy-build-evidence.json"
    reported = 'PgBouncer "1.26.1" \\ odd'
    env = {
        **os.environ,
        "EV_PATH": str(evidence_file),
        "EV_VERSION": "1.26.1",
        "EV_SOURCE_SHA": "a" * 64,
        "EV_EXECUTABLE_SHA": "b" * 64,
        "EV_REPORTED_VERSION": reported,
        "EV_COMPILER": 'cc "13" \\',
        "EV_NEEDED_LIBS": "libssl.so.3 libevent-2.1.so.7 ",
        "EV_PACKAGES": "libssl-dev=3 libevent-dev=2 ",
        "EV_IMAGE": "ubuntu24",
        "EV_IMAGE_VERSION": "test",
        "SOURCE_DATE_EPOCH": "1728864000",
    }
    subprocess.run(
        [sys.executable, "-c", _evidence_writer()],
        env=env,
        check=True,
        timeout=60,
    )
    evidence = json.loads(evidence_file.read_text(encoding="utf-8"))
    assert evidence["schema"] == "proxy-build-evidence/v1"
    assert evidence["executable_sha256"] == "b" * 64
    assert evidence["source_sha256"] == "a" * 64
    assert evidence["reported_version"] == reported
    assert evidence["builder_image"] == "ubuntu24"
    assert evidence["needed_shared_libraries"] == ["libevent-2.1.so.7", "libssl.so.3"]
    assert evidence["build_packages"] == ["libevent-dev=2", "libssl-dev=3"]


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
    assert "build: [a, b]" in text


def test_build_workflow_pins_one_builder_image() -> None:
    """A floating runner label would change the toolchain under the proof."""
    text = WORKFLOW.read_text(encoding="utf-8")
    runners = re.findall(r"(?m)^\s*runs-on:\s*(\S.*)$", text)
    assert len(runners) >= 2
    assert set(runners) == {PINNED_BUILDER_IMAGE}
