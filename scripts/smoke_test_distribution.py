"""Validate built distributions and exercise their installed command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from collections.abc import Mapping, Sequence
from email import policy
from email.message import Message, message_from_bytes
from pathlib import Path, PurePosixPath

EXPECTED_NAME = "oxidelift"
EXPECTED_VERSION = "0.2.0"
PRIVATE_SUFFIXES = (".pem", ".key")
FORBIDDEN_COMPONENTS = {
    ".git",
    ".oxidelift",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
    "build",
    "dist",
    "target",
}
FORBIDDEN_FILES = {
    "phase.lock",
    "pytest-report.xml",
    "coverage.xml",
}
REQUIRED_WHEEL_FILES = {
    "oxidelift/__init__.py",
    "oxidelift/cli.py",
}
REQUIRED_SDIST_FILES = {
    "pyproject.toml",
    "scripts/smoke_test_distribution.py",
    "src/oxidelift/__init__.py",
    "src/oxidelift/cli.py",
    "examples/python_hotpath/hotpath.py",
    "examples/python_hotpath/profile.json",
    "examples/shadow/capture.har",
}


class SmokeTestError(RuntimeError):
    """A validation or installed-command failure with a suitable process status."""

    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def parse_arguments(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True, help="built .whl path")
    parser.add_argument("--sdist", type=Path, required=True, help="built .tar.gz path")
    return parser.parse_args(argv)


def sanitized_environment(
    environment: Mapping[str, str] | None = None, *, venv_bin: Path | None = None
) -> dict[str, str]:
    result = dict(os.environ if environment is None else environment)
    for name in (
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "VIRTUAL_ENV",
        "PIP_PREFIX",
        "PIP_TARGET",
        "PIP_USER",
    ):
        result.pop(name, None)
    if venv_bin is not None:
        result["PATH"] = os.pathsep.join(
            (str(venv_bin), result.get("PATH", ""))
        ).rstrip(os.pathsep)
    result["PYTHONDONTWRITEBYTECODE"] = "1"
    result["PYTHONNOUSERSITE"] = "1"
    return result


def _archive_members(path: Path) -> list[str]:
    if path.suffix == ".whl":
        try:
            with zipfile.ZipFile(path) as archive:
                return [
                    name for name in archive.namelist() if not name.endswith("/")
                ]
        except (OSError, zipfile.BadZipFile) as exc:
            raise SmokeTestError(f"cannot read wheel {path}: {exc}") from exc
    if path.name.endswith(".tar.gz"):
        try:
            with tarfile.open(path, "r:gz") as archive:
                names: list[str] = []
                for member in archive.getmembers():
                    if not member.isfile():
                        continue
                    archive_path = PurePosixPath(member.name)
                    parts = archive_path.parts
                    if archive_path.is_absolute() or ".." in parts:
                        raise SmokeTestError(
                            f"unsafe archive member in {path.name}: {member.name}"
                        )
                    if len(parts) < 2:
                        raise SmokeTestError(
                            f"sdist member lacks a top-level directory: {member.name}"
                        )
                    if parts[0].lower() in FORBIDDEN_COMPONENTS:
                        raise SmokeTestError(
                            f"forbidden sdist root directory in {path.name}: {parts[0]}"
                        )
                    names.append(PurePosixPath(*parts[1:]).as_posix())
                return names
        except (OSError, tarfile.TarError) as exc:
            raise SmokeTestError(f"cannot read sdist {path}: {exc}") from exc
    raise SmokeTestError(f"unsupported distribution filename: {path.name}")


def _validate_member_names(path: Path, members: list[str]) -> None:
    for name in members:
        member_path = PurePosixPath(name)
        lowered_parts = {part.lower() for part in member_path.parts}
        basename = member_path.name.lower()
        if member_path.is_absolute() or ".." in member_path.parts:
            raise SmokeTestError(f"unsafe archive member in {path.name}: {name}")
        if lowered_parts & FORBIDDEN_COMPONENTS or basename in FORBIDDEN_FILES:
            raise SmokeTestError(f"forbidden build or state file in {path.name}: {name}")
        if basename.endswith(PRIVATE_SUFFIXES) or any(
            marker in basename for marker in ("private-key", "private_key")
        ):
            raise SmokeTestError(f"private key material in {path.name}: {name}")
        if basename.endswith((".receipt.json", ".refusal.json")):
            raise SmokeTestError(f"generated evidence in {path.name}: {name}")
        if "benchmark" in basename or "branch-metadata" in basename:
            raise SmokeTestError(f"generated report or branch metadata in {path.name}: {name}")


def _metadata_message(path: Path) -> Message:
    try:
        if path.suffix == ".whl":
            with zipfile.ZipFile(path) as archive:
                matches = [
                    name
                    for name in archive.namelist()
                    if name.endswith(".dist-info/METADATA")
                ]
                if len(matches) != 1:
                    raise SmokeTestError(
                        f"{path.name} must contain exactly one package metadata file"
                    )
                data = archive.read(matches[0])
        else:
            with tarfile.open(path, "r:gz") as archive:
                matches = [
                    member
                    for member in archive.getmembers()
                    if member.isfile() and PurePosixPath(member.name).name == "PKG-INFO"
                ]
                if len(matches) != 1:
                    raise SmokeTestError(
                        f"{path.name} must contain exactly one package metadata file"
                    )
                stream = archive.extractfile(matches[0])
                if stream is None:
                    raise SmokeTestError(f"cannot read metadata from {path.name}")
                with stream:
                    data = stream.read()
        return message_from_bytes(data, policy=policy.default)
    except (OSError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise SmokeTestError(f"cannot read metadata from {path.name}: {exc}") from exc


def validate_distribution(path: Path) -> None:
    if not path.is_file():
        raise SmokeTestError(f"distribution does not exist: {path}")
    members = _archive_members(path)
    _validate_member_names(path, members)
    if path.suffix == ".whl":
        missing = REQUIRED_WHEEL_FILES - set(members)
    elif path.name.endswith(".tar.gz"):
        missing = REQUIRED_SDIST_FILES - set(members)
    else:
        raise SmokeTestError(f"unsupported distribution filename: {path.name}")
    if missing:
        raise SmokeTestError(f"{path.name} is missing required files: {sorted(missing)}")
    metadata = _metadata_message(path)
    if (
        metadata.get("Name", "").lower() != EXPECTED_NAME
        or metadata.get("Version") != EXPECTED_VERSION
        or not metadata.get("Requires-Python", "").startswith(">=")
    ):
        raise SmokeTestError(f"{path.name} has unexpected or incomplete package metadata")


def run_command(
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    expect_success: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        list(command),
        cwd=cwd,
        env=dict(environment),
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    succeeded = result.returncode == 0
    if succeeded != expect_success:
        output = result.stdout.strip()
        detail = f": {output}" if output else ""
        status = result.returncode if not succeeded else 1
        raise SmokeTestError(
            f"command {' '.join(command)!r} returned {result.returncode}{detail}",
            exit_code=status,
        )
    return result


def _venv_paths(venv_path: Path) -> tuple[Path, Path]:
    if os.name == "nt":
        scripts = venv_path / "Scripts"
        return scripts / "python.exe", scripts / "oxidelift.exe"
    scripts = venv_path / "bin"
    return scripts / "python", scripts / "oxidelift"


def _assert_output(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeTestError(message)


def smoke_installation(distribution: Path, source_root: Path) -> None:
    validate_distribution(distribution)
    with tempfile.TemporaryDirectory(prefix="oxidelift-distribution-smoke-") as temp:
        workspace = Path(temp)
        venv_path = workspace / "venv"
        venv.EnvBuilder(with_pip=True).create(venv_path)
        venv_python, command = _venv_paths(venv_path)
        environment = sanitized_environment(venv_bin=command.parent)
        run_command(
            [str(venv_python), "-m", "pip", "install", str(distribution.resolve())],
            cwd=workspace,
            environment=environment,
        )

        inputs = workspace / "fixtures"
        (inputs / "python_hotpath").mkdir(parents=True)
        shutil.copy2(
            source_root / "examples/python_hotpath/hotpath.py",
            inputs / "python_hotpath/hotpath.py",
        )
        shutil.copy2(
            source_root / "examples/python_hotpath/profile.json",
            inputs / "python_hotpath/profile.json",
        )
        (inputs / "shadow").mkdir()
        shutil.copy2(
            source_root / "examples/shadow/capture.har", inputs / "shadow/capture.har"
        )

        run_command([str(command), "--version"], cwd=workspace, environment=environment)
        run_command([str(command), "--help"], cwd=workspace, environment=environment)
        config = workspace / "oxidelift.toml"
        run_command(
            [str(command), "init", "--config", str(config)],
            cwd=workspace,
            environment=environment,
        )
        key_path = workspace / ".oxidelift/signing-key.pem"
        run_command(
            [str(command), "key", "show", "--signing-key", str(key_path)],
            cwd=workspace,
            environment=environment,
        )

        python_fixture = inputs / "python_hotpath"
        xray = run_command(
            [
                str(command),
                "xray",
                str(python_fixture),
                "--profile",
                str(python_fixture / "profile.json"),
                "--format",
                "json",
            ],
            cwd=workspace,
            environment=environment,
        )
        findings = json.loads(xray.stdout)
        _assert_output(
            any(item["symbol"] == "tiny" and item["suitability"] == "refuse" for item in findings),
            "xray did not report the expected tiny-function refusal",
        )
        output = workspace / "generated"
        run_command(
            [
                str(command),
                "compile",
                "--runtime",
                "python",
                "--source",
                str(python_fixture / "hotpath.py"),
                "--symbol",
                "score_batch",
                "--output",
                str(output),
                "--no-check",
            ],
            cwd=workspace,
            environment=environment,
        )
        _assert_output((output / "Cargo.toml").is_file(), "compile did not create its Rust crate")

        refusal = workspace / "refusal.json"
        run_command(
            [
                str(command),
                "compile",
                "--runtime",
                "python",
                "--source",
                str(python_fixture / "hotpath.py"),
                "--symbol",
                "missing_symbol",
                "--output",
                str(workspace / "refused"),
                "--refusal-out",
                str(refusal),
                "--signing-key",
                str(key_path),
            ],
            cwd=workspace,
            environment=environment,
            expect_success=False,
        )
        _assert_output(refusal.is_file(), "compile refusal did not produce signed evidence")
        run_command(
            [str(command), "refusal", "verify", str(refusal)],
            cwd=workspace,
            environment=environment,
        )

        event_file = workspace / "events.jsonl"
        run_command(
            [
                str(command),
                "shadow",
                "ingest",
                str(inputs / "shadow/capture.har"),
                "--kind",
                "har",
                "--output",
                str(event_file),
            ],
            cwd=workspace,
            environment=environment,
        )
        persisted = event_file.read_text(encoding="utf-8")
        _assert_output(
            "not-persisted" not in persisted and "example.invalid" not in persisted,
            "HAR ingest persisted raw fixture values",
        )


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_arguments(argv)
    root = Path(__file__).resolve().parents[1]
    try:
        smoke_installation(args.wheel, root)
        smoke_installation(args.sdist, root)
    except SmokeTestError as exc:
        print(f"distribution smoke test failed: {exc}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"distribution smoke test failed: {exc}", file=sys.stderr)
        return 1
    print("wheel and sdist clean-install smoke tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
