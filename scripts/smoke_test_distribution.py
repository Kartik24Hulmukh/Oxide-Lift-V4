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
    "pytest-report.xml",
    "coverage.xml",
    ".coverage",
    "branch.json",
    "branch.txt",
    "branch-metadata.json",
    "receipt.json",
    "refusal.json",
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
RAW_FIXTURE_VALUES = ("not-persisted", "not-persisted@example.invalid")


def _load_project_metadata() -> tuple[str, str]:
    metadata = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project = metadata.get("project")
    if not isinstance(project, dict):
        raise SystemExit("pyproject.toml is missing [project]")
    name = project.get("name")
    version = project.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise SystemExit("pyproject.toml is missing project name or version")
    return name, version


def _normalise_name(value: str) -> str:
    return value.strip().lower().replace("_", "-")


def _check_metadata(message: Message, *, expected_name: str, expected_version: str) -> None:
    name = message.get("Name")
    version = message.get("Version")
    if name is None or _normalise_name(name) != _normalise_name(expected_name):
        raise SystemExit(f"distribution name mismatch: {name!r}")
    if version != expected_version:
        raise SystemExit(f"distribution version mismatch: {version!r}")


def _metadata_from_bytes(data: bytes) -> Message:
    return BytesParser(policy=policy.default).parsebytes(data)


def _check_posix_path(name: str) -> PurePosixPath:
    if not name or "\x00" in name:
        raise SystemExit("archive contains an empty or NUL path")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise SystemExit(f"archive path escapes extraction root: {name}")
    parts = set(path.parts)
    if parts & FORBIDDEN_COMPONENTS:
        raise SystemExit(f"archive contains forbidden path component: {name}")
    if path.name.lower() in FORBIDDEN_FILES:
        raise SystemExit(f"archive contains generated evidence file: {name}")
    if path.suffix.lower() in PRIVATE_SUFFIXES:
        raise SystemExit(f"archive contains private-key-like file: {name}")
    return path


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return mode & 0o170000 == 0o120000


def validate_wheel(path: Path, *, expected_name: str, expected_version: str) -> None:
    if not path.is_file() or path.suffix != ".whl":
        raise SystemExit(f"wheel path is invalid: {path}")
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        names = {info.filename for info in infos if not info.is_dir()}
        for info in infos:
            _check_posix_path(info.filename.rstrip("/"))
            if _is_zip_symlink(info):
                raise SystemExit(f"wheel contains a symlink: {info.filename}")
        missing = REQUIRED_WHEEL_FILES - names
        if missing:
            raise SystemExit(f"wheel is missing required files: {sorted(missing)}")
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise SystemExit(f"wheel must contain exactly one METADATA file: {metadata_names}")
        _check_metadata(
            _metadata_from_bytes(archive.read(metadata_names[0])),
            expected_name=expected_name,
            expected_version=expected_version,
        )


def validate_sdist(path: Path, *, expected_name: str, expected_version: str) -> None:
    if not path.is_file() or not path.name.endswith(".tar.gz"):
        raise SystemExit(f"source distribution path is invalid: {path}")
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        roots: set[str] = set()
        files: set[str] = set()
        pkg_info_members: list[tarfile.TarInfo] = []
        for member in members:
            name = member.name.rstrip("/")
            _check_posix_path(name)
            if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise SystemExit(f"sdist contains a link or special file: {member.name}")
            posix = PurePosixPath(name)
            if not posix.parts:
                raise SystemExit("sdist contains an empty member name")
            roots.add(posix.parts[0])
            if member.isfile():
                relative = PurePosixPath(*posix.parts[1:]).as_posix()
                files.add(relative)
                if relative == "PKG-INFO":
                    pkg_info_members.append(member)
        if len(roots) != 1:
            raise SystemExit(f"sdist must contain one versioned root: {sorted(roots)}")
        expected_root = f"{expected_name}-{expected_version}"
        if next(iter(roots)) != expected_root:
            raise SystemExit(f"sdist root mismatch: {next(iter(roots))!r}")
        missing = REQUIRED_SDIST_FILES - files
        if missing:
            raise SystemExit(f"sdist is missing required files: {sorted(missing)}")
        if len(pkg_info_members) != 1:
            raise SystemExit("sdist must contain exactly one root PKG-INFO")
        extracted = archive.extractfile(pkg_info_members[0])
        if extracted is None:
            raise SystemExit("cannot read sdist PKG-INFO")
        _check_metadata(
            _metadata_from_bytes(extracted.read()),
            expected_name=expected_name,
            expected_version=expected_version,
        )


def _venv_python(root: Path) -> Path:
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _venv_executable(root: Path, name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    return root / ("Scripts" if os.name == "nt" else "bin") / f"{name}{suffix}"


def _run(
    command: Sequence[str | Path],
    *,
    cwd: Path,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment.pop("PYTHONPATH", None)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [str(part) for part in command],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if check and completed.returncode != 0:
        raise SystemExit(
            "command failed:\n"
            f"  {' '.join(str(part) for part in command)}\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    return completed


def _assert_json_ok(output: str, *, key: str = "ok") -> Mapping[str, object]:
    payload = json.loads(output)
    if not isinstance(payload, dict):
        raise SystemExit("expected JSON object output")
    if payload.get(key) is not True:
        raise SystemExit(f"expected {key}=true in output: {output}")
    return payload


def smoke_install(artifact: Path, *, source_root: Path, expected_version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="oxidelift-dist-smoke-") as raw_tmp:
        tmp = Path(raw_tmp)
        env_dir = tmp / "venv"
        workdir = tmp / "work"
        workdir.mkdir()
        venv.EnvBuilder(with_pip=True).create(env_dir)
        python = _venv_python(env_dir)
        oxidelift = _venv_executable(env_dir, "oxidelift")
        _run([python, "-m", "pip", "install", "--upgrade", "pip"], cwd=workdir)
        _run([python, "-m", "pip", "install", artifact], cwd=workdir)

        module_version = _run([python, "-m", "oxidelift", "--version"], cwd=workdir).stdout.strip()
        console_version = _run([oxidelift, "--version"], cwd=workdir).stdout.strip()
        expected_cli_version = f"oxidelift {expected_version}"
        if module_version != expected_cli_version or console_version != expected_cli_version:
            raise SystemExit(
                "installed version mismatch: "
                f"module={module_version!r}, console={console_version!r}"
            )

        init_result = _run([oxidelift, "init"], cwd=workdir)
        if "created" not in init_result.stdout:
            raise SystemExit(f"init did not report creation: {init_result.stdout}")
        key_info = _run(
            [oxidelift, "key", "show", "--signing-key", workdir / ".oxidelift/signing-key.pem"],
            cwd=workdir,
        )
        if "sha256:" not in key_info.stdout:
            raise SystemExit(f"key show did not emit a key id: {key_info.stdout}")

        _run(
            [
                oxidelift,
                "xray",
                source_root / "examples/python_hotpath/hotpath.py",
                "--profile",
                source_root / "examples/python_hotpath/profile.json",
                "--format",
                "json",
            ],
            cwd=workdir,
        )
        refusal = workdir / "refusal.json"
        failed_compile = _run(
            [
                oxidelift,
                "compile",
                "--runtime",
                "python",
                "--source",
                source_root / "examples/python_hotpath/hotpath.py",
                "--symbol",
                "missing_symbol_for_distribution_smoke",
                "--output",
                workdir / "generated",
                "--refusal-out",
                refusal,
                "--signing-key",
                workdir / ".oxidelift/signing-key.pem",
            ],
            cwd=workdir,
            check=False,
        )
        if failed_compile.returncode == 0 or not refusal.is_file():
            raise SystemExit("unsupported compile did not write a signed refusal")
        _assert_json_ok(
            _run([oxidelift, "refusal", "verify", refusal], cwd=workdir).stdout,
            key="ok",
        )

        events = workdir / "events.jsonl"
        _run(
            [
                oxidelift,
                "shadow",
                "ingest",
                source_root / "examples/shadow/capture.har",
                "--kind",
                "har",
                "--output",
                events,
            ],
            cwd=workdir,
        )
        event_text = events.read_text(encoding="utf-8")
        if not event_text.strip():
            raise SystemExit("shadow ingest wrote no events")
        for raw_value in RAW_FIXTURE_VALUES:
            if raw_value in event_text:
                raise SystemExit("shadow ingest persisted raw fixture values")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--sdist", type=Path, required=True)
    args = parser.parse_args(argv)

    source_root = Path.cwd().resolve()
    expected_name, expected_version = _load_project_metadata()
    if _normalise_name(expected_name) != EXPECTED_NAME:
        raise SystemExit(f"unexpected project name: {expected_name}")
    wheel = args.wheel.resolve()
    sdist = args.sdist.resolve()
    validate_wheel(wheel, expected_name=expected_name, expected_version=expected_version)
    validate_sdist(sdist, expected_name=expected_name, expected_version=expected_version)
    smoke_install(wheel, source_root=source_root, expected_version=expected_version)
    smoke_install(sdist, source_root=source_root, expected_version=expected_version)
    print(f"validated {wheel.name} and {sdist.name} on Python {sys.version.split()[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
