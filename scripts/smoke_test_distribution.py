"""Validate built distributions and prove their installed entry points work off-tree."""

from __future__ import annotations

import argparse
import email.parser
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import venv
import zipfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

EXPECTED_NAME = "oxidelift"
EXPECTED_WHEEL_FILES = {
    "oxidelift/__init__.py",
    "oxidelift/__main__.py",
    "oxidelift/cli.py",
}
EXPECTED_SDIST_FILES = {
    "pyproject.toml",
    "scripts/smoke_test_distribution.py",
    "src/oxidelift/__init__.py",
    "src/oxidelift/__main__.py",
    "src/oxidelift/cli.py",
}
FORBIDDEN_PARTS = {
    ".git",
    ".oxidelift",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "htmlcov",
    "node_modules",
    "target",
    "venv",
}
FORBIDDEN_NAMES = {".coverage", "branch.json", "receipt.json", "refusal.json"}
PRIVATE_KEY_PATTERN = re.compile(
    r"(?:^|[-_.])(?:private|secret|signing)[-_.]?.*\.(?:key|pem)$", re.I
)


class SmokeError(RuntimeError):
    """Distribution validation or installed smoke failure."""


def _safe_path(raw: str) -> PurePosixPath:
    normalized = raw.replace("\\", "/")
    path = PurePosixPath(normalized)
    if not normalized or normalized.startswith("/") or path.is_absolute():
        raise SmokeError(f"unsafe absolute or empty archive path: {raw!r}")
    if any(part in {"", ".", ".."} for part in path.parts):
        raise SmokeError(f"unsafe archive path component: {raw!r}")
    if path.parts[0].endswith(":"):
        raise SmokeError(f"unsafe drive-qualified archive path: {raw!r}")
    if any(part in FORBIDDEN_PARTS for part in path.parts):
        raise SmokeError(f"forbidden generated/build path in archive: {raw!r}")
    if path.name in FORBIDDEN_NAMES or PRIVATE_KEY_PATTERN.search(path.name):
        raise SmokeError(f"forbidden evidence or private-key-like file: {raw!r}")
    return path


def _metadata_version(contents: bytes) -> tuple[str, str]:
    message = email.parser.BytesParser().parsebytes(contents)
    name = message.get("Name")
    version = message.get("Version")
    if not name or not version:
        raise SmokeError("distribution metadata lacks Name or Version")
    return name.lower().replace("_", "-"), version


def _validate_wheel(path: Path, version: str) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) != len({info.filename for info in infos}):
                raise SmokeError("wheel contains duplicate archive paths")
            files: set[str] = set()
            metadata: list[bytes] = []
            for info in infos:
                member = _safe_path(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise SmokeError(f"wheel contains a symbolic link: {info.filename!r}")
                if not info.is_dir():
                    files.add(member.as_posix())
                if member.name == "METADATA" and ".dist-info" in member.parent.name:
                    metadata.append(archive.read(info))
            missing = EXPECTED_WHEEL_FILES - files
            if missing:
                raise SmokeError(f"wheel is missing required files: {sorted(missing)}")
            if len(metadata) != 1:
                raise SmokeError("wheel must contain exactly one METADATA file")
            if _metadata_version(metadata[0]) != (EXPECTED_NAME, version):
                raise SmokeError("wheel metadata name/version disagrees with pyproject.toml")
    except zipfile.BadZipFile as exc:
        raise SmokeError(f"invalid wheel archive: {exc}") from exc


def _validate_sdist(path: Path, version: str) -> None:
    try:
        with tarfile.open(path, mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            if len(names) != len(set(names)):
                raise SmokeError("sdist contains duplicate archive paths")
            roots: set[str] = set()
            files: set[str] = set()
            metadata: list[bytes] = []
            for member in members:
                archive_path = _safe_path(member.name)
                roots.add(archive_path.parts[0])
                if member.issym() or member.islnk() or not (member.isdir() or member.isfile()):
                    raise SmokeError(f"sdist contains a link or special file: {member.name!r}")
                if member.isfile():
                    relative = PurePosixPath(*archive_path.parts[1:]).as_posix()
                    files.add(relative)
                    if archive_path.name == "PKG-INFO":
                        extracted = archive.extractfile(member)
                        if extracted is None:
                            raise SmokeError("could not read sdist PKG-INFO")
                        metadata.append(extracted.read())
            expected_root = f"{EXPECTED_NAME}-{version}"
            if roots != {expected_root}:
                raise SmokeError(f"sdist root must be {expected_root!r}, got {sorted(roots)}")
            missing = EXPECTED_SDIST_FILES - files
            if missing:
                raise SmokeError(f"sdist is missing required files: {sorted(missing)}")
            if len(metadata) != 1:
                raise SmokeError("sdist must contain exactly one PKG-INFO file")
            if _metadata_version(metadata[0]) != (EXPECTED_NAME, version):
                raise SmokeError("sdist metadata name/version disagrees with pyproject.toml")
    except tarfile.TarError as exc:
        raise SmokeError(f"invalid sdist archive: {exc}") from exc


def _run(command: Sequence[str], *, cwd: Path, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        list(command),
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if completed.returncode != 0:
        raise SmokeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed.stdout


def _venv_executable(root: Path, name: str) -> Path:
    scripts = root / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    return scripts / f"{name}{suffix}"


def _smoke_artifact(artifact: Path, version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="oxidelift-dist-") as raw:
        root = Path(raw).resolve()
        environment = root / "environment"
        work = root / "work"
        work.mkdir()
        venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        python = _venv_executable(environment, "python")
        cli = _venv_executable(environment, "oxidelift")
        clean_env = {
            "HOME": str(root / "home"),
            "PATH": str(python.parent),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        if os.name == "nt":
            for variable in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
                if value := os.environ.get(variable):
                    clean_env[variable] = value
        _run([str(python), "-m", "pip", "install", str(artifact)], cwd=work)
        expected = f"oxidelift {version}"
        module_version = _run(
            [str(python), "-m", "oxidelift", "--version"], cwd=work, env=clean_env
        ).strip()
        if module_version != expected:
            raise SmokeError("python -m oxidelift reported an unexpected version")
        console_version = _run([str(cli), "--version"], cwd=work, env=clean_env).strip()
        if console_version != expected:
            raise SmokeError("installed console entry point reported an unexpected version")
        _run([str(cli), "--help"], cwd=work, env=clean_env)


def _workflow_escape(message: str) -> str:
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--sdist", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--skip-validation", action="store_true")
    args = parser.parse_args(argv)

    try:
        project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
        version = project["project"]["version"]
        if not isinstance(version, str):
            raise SmokeError("pyproject.toml project.version must be a string")
        artifacts = (args.wheel.resolve(strict=True), args.sdist.resolve(strict=True))
        wheel, sdist = artifacts
        if not args.skip_validation:
            _validate_wheel(wheel, version)
            _validate_sdist(sdist, version)
        if not args.validate_only:
            for artifact in artifacts:
                _smoke_artifact(artifact, version)
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError, SmokeError) as exc:
        message = f"distribution smoke failed: {exc}"
        print(message, file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(
                f"::error title=Distribution smoke::{_workflow_escape(message)}",
                file=sys.stderr,
            )
        return 1
    print("distribution smoke passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
