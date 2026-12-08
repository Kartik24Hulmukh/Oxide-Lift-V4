from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.smoke_test_distribution import (
    SmokeTestError,
    _validate_member_names,
    parse_arguments,
    run_command,
    sanitized_environment,
)


def test_distribution_arguments_accept_built_artifacts() -> None:
    args = parse_arguments(["--wheel", "dist/oxidelift.whl", "--sdist", "dist/oxidelift.tar.gz"])

    assert args.wheel == Path("dist/oxidelift.whl")
    assert args.sdist == Path("dist/oxidelift.tar.gz")


def test_sanitized_environment_removes_checkout_python_paths() -> None:
    environment = sanitized_environment(
        {
            "PATH": "/usr/bin",
            "PYTHONPATH": "/checkout/src",
            "PYTHONHOME": "/checkout",
            "PYTHONUSERBASE": "/user/site",
            "VIRTUAL_ENV": "/checkout/.venv",
            "PIP_TARGET": "/checkout/site-packages",
        },
        venv_bin=Path("/temporary/venv/bin"),
    )

    assert environment["PATH"] == "/temporary/venv/bin:/usr/bin"
    assert not {
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "VIRTUAL_ENV",
        "PIP_TARGET",
    } & environment.keys()
    assert environment["PYTHONNOUSERSITE"] == "1"


@pytest.mark.parametrize(
    "member",
    [
        "tests/private-signing-key.pem",
        "tests/refusal.json",
        "PHASE.lock",
        "examples/unlisted.txt",
        "tests/.pytest_cache/state",
        "tests/oxidelift.egg-info/PKG-INFO",
        "examples/benchmarks/report.json",
        "branches/release.json",
        ".coverage",
    ],
)
def test_sdist_content_check_rejects_private_generated_and_unlisted_files(
    member: str,
) -> None:
    with pytest.raises(SmokeTestError):
        _validate_member_names(Path("dist/oxidelift.tar.gz"), [member], "0.2.0")


def test_command_failure_propagates_exit_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failed_run(
        command: list[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 29, "installed command failed")

    monkeypatch.setattr(subprocess, "run", failed_run)

    with pytest.raises(SmokeTestError, match="installed command failed") as error:
        run_command(
            ["oxidelift", "--version"],
            cwd=tmp_path,
            environment={"PATH": "/temporary/venv/bin"},
        )

    assert error.value.exit_code == 29
