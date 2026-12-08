from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts.package_smoke import validate_archive


WHEEL_FILES = {
    "oxidelift/__init__.py",
    "oxidelift/__main__.py",
    "oxidelift/cli.py",
    "oxidelift/shadow/cli.py",
    "oxidelift/shadow/cow.py",
    "oxidelift/shadow/provider_policy.py",
    "oxidelift-0.2.0.dist-info/RECORD",
}
SDIST_FILES = {
    "oxidelift-0.2.0/README.md",
    "oxidelift-0.2.0/LICENSE",
    "oxidelift-0.2.0/SECURITY.md",
    "oxidelift-0.2.0/pyproject.toml",
    "oxidelift-0.2.0/src/oxidelift/__init__.py",
    "oxidelift-0.2.0/src/oxidelift/__main__.py",
    "oxidelift-0.2.0/src/oxidelift/cli.py",
    "oxidelift-0.2.0/src/oxidelift/shadow/cli.py",
}


def _wheel(path: Path, names: set[str]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(name, "")


def _sdist(path: Path, names: set[str]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name in names:
            content = b""
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))


def test_validate_archive_accepts_complete_wheel_and_sdist(tmp_path: Path) -> None:
    wheel = tmp_path / "oxidelift-0.2.0-py3-none-any.whl"
    sdist = tmp_path / "oxidelift-0.2.0.tar.gz"
    _wheel(wheel, WHEEL_FILES)
    _sdist(sdist, SDIST_FILES)
    validate_archive(wheel)
    validate_archive(sdist)


def test_validate_archive_rejects_secret_shaped_file(tmp_path: Path) -> None:
    wheel = tmp_path / "oxidelift-0.2.0-py3-none-any.whl"
    _wheel(wheel, WHEEL_FILES | {"oxidelift/release-private-key.pem"})
    with pytest.raises(ValueError, match="credential/cache-like"):
        validate_archive(wheel)


def test_validate_archive_rejects_traversal_and_missing_runtime(tmp_path: Path) -> None:
    traversal = tmp_path / "unsafe.whl"
    _wheel(traversal, WHEEL_FILES | {"../outside.txt"})
    with pytest.raises(ValueError, match="unsafe path"):
        validate_archive(traversal)

    incomplete = tmp_path / "incomplete.whl"
    _wheel(incomplete, {"oxidelift/__init__.py"})
    with pytest.raises(ValueError, match="missing required files"):
        validate_archive(incomplete)
