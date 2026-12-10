"""Focused security tests for executable-bound proxy approval."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.shadow.proxy_backend import (
    ApprovedBinarySpec,
    DescriptorVersionRunner,
    LocalProxyBackend,
)

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not Path("/proc/self/fd").is_dir(),
    reason="descriptor-bound version probing requires Linux procfs",
)


@dataclass
class VersionResult:
    returncode: int = 0
    stdout: str = "PgBouncer 1.26.1\n"
    stderr: str = ""


def _spec(payload: bytes) -> ApprovedBinarySpec:
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=hashlib.sha256(payload).hexdigest(),
    )


def _backend(
    binary: Path,
    payload: bytes,
    runner: DescriptorVersionRunner,
) -> LocalProxyBackend:
    def which(_name: str) -> str | None:
        return str(binary)

    return LocalProxyBackend(
        Path("/coordinator/socket"),
        "postgresql://db.example.com/shadow",
        approved_spec=_spec(payload),
        which=which,
        validator=lambda path: path,
        descriptor_version_runner=runner,
    )


def test_version_probe_uses_open_descriptor(tmp_path: Path) -> None:
    payload = b"#!/bin/sh\necho 'PgBouncer 1.26.1'\n"
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(payload)
    binary.chmod(0o700)
    observed: dict[str, object] = {}

    def runner(
        args: Sequence[str], *, pass_fds: Sequence[int], timeout: int
    ) -> VersionResult:
        observed.update(args=tuple(args), pass_fds=tuple(pass_fds), timeout=timeout)
        return VersionResult()

    lease = _backend(binary, payload, runner).acquire()
    assert lease.executable is not None
    pass_fds = observed["pass_fds"]
    assert isinstance(pass_fds, tuple)
    assert observed["args"] == (f"/proc/self/fd/{pass_fds[0]}", "--version")
    assert observed["timeout"] == 5


def test_nonzero_version_probe_refuses_deceptive_output(tmp_path: Path) -> None:
    payload = b"#!/bin/sh\nexit 0\n"
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(payload)
    binary.chmod(0o700)

    def runner(
        _args: Sequence[str], *, pass_fds: Sequence[int], timeout: int
    ) -> VersionResult:
        del pass_fds, timeout
        return VersionResult(returncode=7)

    with pytest.raises(SandboxUnavailableError, match="version probe failed"):
        _backend(binary, payload, runner).acquire()


def test_symlinked_executable_is_refused(tmp_path: Path) -> None:
    payload = b"#!/bin/sh\nexit 0\n"
    target = tmp_path / "real"
    target.write_bytes(payload)
    target.chmod(0o700)
    link = tmp_path / "pgbouncer"
    link.symlink_to(target)

    def runner(
        _args: Sequence[str], *, pass_fds: Sequence[int], timeout: int
    ) -> VersionResult:
        del pass_fds, timeout
        return VersionResult()

    with pytest.raises(SandboxUnavailableError, match="unsafe"):
        _backend(link, payload, runner).acquire()


def test_path_replacement_during_probe_keeps_original_capability(tmp_path: Path) -> None:
    payload = b"#!/bin/sh\nexit 0\n"
    replacement = b"#!/bin/sh\nexit 1\n"
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(payload)
    binary.chmod(0o700)

    def runner(
        _args: Sequence[str], *, pass_fds: Sequence[int], timeout: int
    ) -> VersionResult:
        del pass_fds, timeout
        moved = binary.with_suffix(".old")
        binary.rename(moved)
        binary.write_bytes(replacement)
        binary.chmod(0o700)
        return VersionResult()

    lease = _backend(binary, payload, runner).acquire()
    assert lease.executable is not None
    assert lease.executable.sha256 == hashlib.sha256(payload).hexdigest()
    assert binary.read_bytes() == replacement
