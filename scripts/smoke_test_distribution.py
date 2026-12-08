"""Validate built distributions and exercise their installed command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import venv
import zipfile
from collections.abc import Mapping, Sequence
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

EXPECTED_NAME = "oxidelift"
PRIVATE_SUFFIXES = (".pem", ".key")
FORBIDDEN_COMPONENTS = {
    ".git",
    ".oxidelift",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "htmlcov",
    "node_modules",
    "target",
    "venv",
    "branches",
}
FORBIDDEN_FILES = {
    "phase.lock",
    "pytest-report.xml",
    "coverage.xml",
    ".coverage",
    "branch.json",
    "branch.txt",
    "branch-metadata.json",
    "receipt.json",
    "refusal.json",
}
ALLOWED_SDIST_ROOT_FILES = {
    ".gitignore",
    "LICENSE",
    "PKG-INFO",
    "README.md",
    "SECURITY.md",
    "pyproject.toml",
}
REQUIRED_WHEEL_FILES = {
    "oxidelift/__init__.py",
    "oxidelift/__main__.py",
    "oxidelift/cli.py",
}
REQUIRED_SDIST_FILES = {
    "pyproject.toml",
    "scripts/smoke_test_distribution.py",
    "src/oxidelift/__init__.py",
    "src/oxidelift/__main__.py",
    "src/oxidelift/cli.py",
    "examples/python_hotpath/hotpath.py",
    "examples/python_hotpath/profile.json",
    "examples/shadow/capture.har",
}


class DistributionError(RuntimeError):
    """Raised when an archive or clean-install smoke check fails."""


def _normalised_name(value: str) -> str:
    return value.lower().replace("_", "-").replace(".", "-")


def _archive_member(path: str) -> PurePosixPath:
    member = PurePosixPath(path)
    if member.is_absolute() or ".." in member.parts or not member.parts:
        raise DistributionError(f"unsafe archive member path: {path}")
    return member


def _reject_forbidden(member: PurePosixPath) -> None:
    lowered = [part.lower() for part in member.parts]
    if any(part in FORBIDDEN_COMPONENTS for part in lowered):
        raise DistributionError(f"forbidden archive component: {member}")
    if member.name.lower() in FORBIDDEN_FILES:
        raise DistributionError(f"forbidden generated evidence file: {member}")
    if member.suffix.lower() in PRIVATE_SUFFIXES:
        raise DistributionError(f"private-key-like file in distribution: {member}")
    if member.is_absolute() or ".." in member.parts:
        raise DistributionError(f"unsafe archive member path: {member}")


def _metadata_fields(message: Message) -> tuple[str, str]:
    name = message.get("Name")
    version = message.get("Version")
    if not name or not version:
        raise DistributionError("distribution metadata is missing Name or Version")
    if _normalised_name(name) != EXPECTED_NAME:
        raise DistributionError(f"unexpected project name in metadata: {name}")
    return name, version


def _expected_version(project_root: Path) -> str:
    payload = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
    version = payload.get("project", {}).get("version")
    if not isinstance(version, str) or not version:
        raise DistributionError("pyproject.toml is missing project.version")
    return version


def _validate_wheel(path: Path, expected_version: str) -> None:
    if not path.is_file() or path.suffix != ".whl":
        raise DistributionError(f"wheel does not exist: {path}")
    with zipfile.ZipFile(path) as archive:
        names: list[PurePosixPath] = []
        for info in archive.infolist():
            member = _archive_member(info.filename)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise DistributionError(f"links are not permitted in the wheel: {member}")
            _reject_forbidden(member)
            names.append(member)
        metadata_members = [member for member in names if member.name == "METADATA"]
        if len(metadata_members) != 1:
            raise DistributionError("wheel must contain exactly one METADATA file")
        message = BytesParser(policy=policy.default).parsebytes(
            archive.read(str(metadata_members[0]))
        )
        _, version = _metadata_fields(message)
        if version != expected_version:
            raise DistributionError("wheel version does not match pyproject.toml")
        available = {str(member) for member in names}
        for required in REQUIRED_WHEEL_FILES:
            if required not in available:
                raise DistributionError(f"wheel is missing required file: {required}")


def _sdist_relative(member: PurePosixPath) -> PurePosixPath:
    if len(member.parts) < 2:
        raise DistributionError(f"sdist member is outside its versioned root: {member}")
    return PurePosixPath(*member.parts[1:])


def _validate_sdist(path: Path, expected_version: str) -> None:
    if not path.is_file() or not path.name.endswith(".tar.gz"):
        raise DistributionError(f"source distribution does not exist: {path}")
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        names: list[PurePosixPath] = []
        for raw in members:
            member = _archive_member(raw.name)
            if raw.issym() or raw.islnk():
                raise DistributionError(f"links are not permitted in the sdist: {member}")
            if not raw.isfile() and not raw.isdir():
                raise DistributionError(f"special files are not permitted in the sdist: {member}")
            _reject_forbidden(member)
            if raw.isfile():
                names.append(member)
        roots = {member.parts[0] for member in names}
        if len(roots) != 1:
            raise DistributionError("sdist must have exactly one versioned root")
        relative = {_sdist_relative(member) for member in names}
        root_files = {member.name for member in relative if len(member.parts) == 1}
        unexpected = root_files - ALLOWED_SDIST_ROOT_FILES
        if unexpected:
            raise DistributionError(f"unexpected sdist root files: {sorted(unexpected)}")
        for required in REQUIRED_SDIST_FILES:
            if PurePosixPath(required) not in relative:
                raise DistributionError(f"sdist is missing required file: {required}")
        metadata = [member for member in names if member.name == "PKG-INFO"]
        if len(metadata) != 1:
            raise DistributionError("sdist must contain exactly one PKG-INFO file")
        extracted = archive.extractfile(str(metadata[0]))
        if extracted is None:
            raise DistributionError("unable to read sdist PKG-INFO")
        message = BytesParser(policy=policy.default).parsebytes(extracted.read())
        _, version = _metadata_fields(message)
        if version != expected_version:
            raise DistributionError("sdist version does not match pyproject.toml")


def _venv_python(root: Path) -> Path:
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _venv_cli(root: Path) -> Path:
    return root / ("Scripts/oxidelift.exe" if os.name == "nt" else "bin/oxidelift")


def _run(
    command: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    expected: int = 0,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        list(command),
        cwd=cwd,
        env=dict(env),
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if completed.returncode != expected:
        raise DistributionError(
            f"command returned {completed.returncode}, expected {expected}: {' '.join(command)}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed


def _clean_env(home: Path) -> dict[str, str]:
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
    environment = {key: value for key, value in os.environ.items() if key in allowed}
    environment.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
    )
    environment.pop("PYTHONPATH", None)
    environment.pop("VIRTUAL_ENV", None)
    return environment


def _exercise_artifact(artifact: Path, expected_version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="oxidelift-dist-smoke-") as temporary:
        root = Path(temporary)
        environment_root = root / "venv"
        work = root / "work"
        home = root / "home"
        work.mkdir()
        home.mkdir()
        venv.EnvBuilder(with_pip=True, clear=True).create(environment_root)
        python = _venv_python(environment_root)
        env = _clean_env(home)
        _run(
            [str(python), "-m", "pip", "install", "--no-input", str(artifact.resolve())],
            cwd=work,
            env=env,
        )

        module_help = _run([str(python), "-m", "oxidelift", "--help"], cwd=work, env=env)
        if "OxideLift" not in module_help.stdout:
            raise DistributionError("installed module CLI help output is incomplete")
        console_help = _run([str(_venv_cli(environment_root)), "--help"], cwd=work, env=env)
        if "OxideLift" not in console_help.stdout:
            raise DistributionError("installed console entry-point help output is incomplete")
        version_result = _run(
            [str(python), "-c", "import oxidelift; print(oxidelift.__version__)"],
            cwd=work,
            env=env,
        )
        if version_result.stdout.strip() != expected_version:
            raise DistributionError("installed package reports an unexpected version")

        repository = work / "project"
        repository.mkdir()
        hotpath = repository / "hotpath.py"
        hotpath.write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def unsafe(values: list[int]) -> int:\n"
            "    try:\n        return sum(values)\n    except ValueError:\n        return 0\n",
            encoding="utf-8",
        )
        profile = repository / "profile.json"
        profile.write_text(
            json.dumps(
                {
                    "total_seconds": 1.0,
                    "samples": [
                        {
                            "symbol": "add",
                            "self_seconds": 0.5,
                            "cumulative_seconds": 0.5,
                            "calls": 100,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        config = repository / "oxidelift.toml"
        _run(
            [str(python), "-m", "oxidelift", "init", "--config", str(config)],
            cwd=work,
            env=env,
        )
        signing_key = repository / ".oxidelift" / "signing-key.pem"
        if not signing_key.is_file():
            raise DistributionError("installed CLI did not create a signing key")
        _run(
            [
                str(python),
                "-m",
                "oxidelift",
                "xray",
                str(repository),
                "--profile",
                str(profile),
                "--format",
                "json",
            ],
            cwd=work,
            env=env,
        )
        refusal = repository / "refusal.json"
        _run(
            [
                str(python),
                "-m",
                "oxidelift",
                "compile",
                "--runtime",
                "python",
                "--source",
                str(hotpath),
                "--symbol",
                "unsafe",
                "--output",
                str(repository / "compiled"),
                "--refusal-out",
                str(refusal),
                "--signing-key",
                str(signing_key),
            ],
            cwd=work,
            env=env,
            expected=3,
        )
        if not refusal.is_file():
            raise DistributionError("unsupported compile path did not create signed refusal evidence")

        har = repository / "capture.har"
        har.write_text(
            json.dumps(
                {
                    "log": {
                        "version": "1.2",
                        "creator": {"name": "distribution-smoke", "version": "1"},
                        "entries": [
                            {
                                "startedDateTime": "2026-01-01T00:00:00Z",
                                "time": 1,
                                "request": {
                                    "method": "GET",
                                    "url": "https://example.invalid/items/123",
                                    "headers": [],
                                },
                                "response": {"status": 200, "headers": []},
                            }
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )
        events = repository / "events.jsonl"
        _run(
            [
                str(python),
                "-m",
                "oxidelift",
                "shadow",
                "ingest",
                str(har),
                "--kind",
                "har",
                "--output",
                str(events),
            ],
            cwd=work,
            env=env,
        )
        if not events.is_file() or not events.read_text(encoding="utf-8").strip():
            raise DistributionError("installed shadow ingestion did not emit an event")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--sdist", required=True, type=Path)
    args = parser.parse_args(argv)
    project_root = Path(__file__).resolve().parents[1]
    expected_version = _expected_version(project_root)
    _validate_wheel(args.wheel, expected_version)
    _validate_sdist(args.sdist, expected_version)
    _exercise_artifact(args.wheel, expected_version)
    _exercise_artifact(args.sdist, expected_version)
    print(json.dumps({"ok": True, "version": expected_version}, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DistributionError as exc:
        print(f"distribution smoke failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
