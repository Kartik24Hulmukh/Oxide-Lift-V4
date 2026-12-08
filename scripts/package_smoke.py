#!/usr/bin/env python3
"""Build, inspect, and install OxideLift distributions outside the source tree."""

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
from pathlib import Path, PurePosixPath

_FORBIDDEN_PARTS = {
    ".git",
    ".github",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    ".oxidelift",
}
_FORBIDDEN_SUFFIXES = {".env", ".key", ".pem", ".p12", ".pfx", ".pyc"}
_REQUIRED_WHEEL_SUFFIXES = {
    "oxidelift/__init__.py",
    "oxidelift/__main__.py",
    "oxidelift/cli.py",
    "oxidelift/shadow/cli.py",
    "oxidelift/shadow/cow.py",
    "oxidelift/shadow/provider_policy.py",
}
_REQUIRED_SDIST_SUFFIXES = {
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "pyproject.toml",
    "src/oxidelift/__init__.py",
    "src/oxidelift/__main__.py",
    "src/oxidelift/cli.py",
    "src/oxidelift/shadow/cli.py",
}


def _normalise_member(name: str) -> str:
    value = PurePosixPath(name.replace("\\", "/"))
    if value.is_absolute() or ".." in value.parts:
        raise ValueError(f"archive contains unsafe path: {name}")
    return value.as_posix().lstrip("./")


def _validate_members(names: list[str], required_suffixes: set[str]) -> None:
    normalised = [_normalise_member(name) for name in names if name]
    for name in normalised:
        path = PurePosixPath(name)
        if any(part in _FORBIDDEN_PARTS for part in path.parts):
            raise ValueError(f"archive contains forbidden path: {name}")
        if path.suffix.lower() in _FORBIDDEN_SUFFIXES:
            raise ValueError(f"archive contains credential/cache-like file: {name}")
    missing = {
        suffix
        for suffix in required_suffixes
        if not any(name == suffix or name.endswith(f"/{suffix}") for name in normalised)
    }
    if missing:
        raise ValueError(f"archive is missing required files: {sorted(missing)}")


def validate_archive(path: Path) -> None:
    """Reject unsafe, incomplete, or secret-shaped distribution archives."""
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            bad = archive.testzip()
            if bad is not None:
                raise ValueError(f"wheel contains a corrupt member: {bad}")
            names = archive.namelist()
        _validate_members(names, _REQUIRED_WHEEL_SUFFIXES)
        if not any(name.endswith(".dist-info/RECORD") for name in names):
            raise ValueError("wheel is missing dist-info/RECORD")
        return
    if path.name.endswith(".tar.gz"):
        with tarfile.open(path, mode="r:gz") as archive:
            members = archive.getmembers()
            if any(member.issym() or member.islnk() for member in members):
                raise ValueError("sdist must not contain symbolic or hard links")
            names = [member.name for member in members]
        _validate_members(names, _REQUIRED_SDIST_SUFFIXES)
        return
    raise ValueError(f"unsupported distribution archive: {path.name}")


def _venv_python(environment: Path) -> Path:
    if os.name == "nt":
        return environment / "Scripts" / "python.exe"
    return environment / "bin" / "python"


def _run(command: list[str], *, cwd: Path, env: dict[str, str]) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed.stdout


def smoke_install(archive: Path) -> dict[str, str]:
    """Install one archive into a new venv and exercise public CLI boundaries."""
    with tempfile.TemporaryDirectory(prefix="oxidelift-package-smoke-") as temporary:
        root = Path(temporary)
        environment = root / "venv"
        workspace = root / "workspace"
        workspace.mkdir()
        venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        python = _venv_python(environment)
        clean_env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
        }
        clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
        clean_env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        _run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "--force-reinstall",
                str(archive.resolve()),
            ],
            cwd=workspace,
            env=clean_env,
        )
        version = _run(
            [str(python), "-m", "oxidelift", "--version"],
            cwd=workspace,
            env=clean_env,
        ).strip()
        if not version.startswith("oxidelift "):
            raise RuntimeError(f"unexpected version output: {version!r}")
        _run(
            [str(python), "-m", "oxidelift", "init"],
            cwd=workspace,
            env=clean_env,
        )
        if not (workspace / "oxidelift.toml").is_file():
            raise RuntimeError("installed CLI did not create oxidelift.toml")
        if not (workspace / ".oxidelift" / "signing-key.pem").is_file():
            raise RuntimeError("installed CLI did not create a signing key")
        source = workspace / "hotpath.py"
        source.write_text(
            "def score(values: list[int]) -> int:\n    return sum(values)\n",
            encoding="utf-8",
        )
        xray = _run(
            [str(python), "-m", "oxidelift", "xray", str(source), "--format", "json"],
            cwd=workspace,
            env=clean_env,
        )
        if not isinstance(json.loads(xray), list):
            raise RuntimeError("installed xray command did not return a JSON list")
        _run(
            [str(python), "-m", "oxidelift", "shadow", "--help"],
            cwd=workspace,
            env=clean_env,
        )
        return {"archive": archive.name, "version": version, "status": "ok"}


def _build(root: Path, output: Path) -> list[Path]:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(output)],
        cwd=root,
        stdin=subprocess.DEVNULL,
        timeout=300,
        check=True,
    )
    wheels = sorted(output.glob("*.whl"))
    sdists = sorted(output.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(
            f"expected exactly one wheel and one sdist; found {wheels + sdists}"
        )
    return [wheels[0], sdists[0]]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    output = (args.output or root / "dist" / "package-smoke").resolve()
    results: list[dict[str, str]] = []
    for archive in _build(root, output):
        validate_archive(archive)
        results.append(smoke_install(archive))
    print(json.dumps({"ok": True, "artifacts": results}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
