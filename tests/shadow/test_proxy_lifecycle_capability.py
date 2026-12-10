"""Focused tests for sealed executable launch and retryable cleanup."""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.shadow.proxy_backend import ProxyExecutableCapability, ProxyLease
from oxidelift.shadow.proxy_lifecycle import LocalProxyLifecycle, RunningProxy

pytestmark = pytest.mark.skipif(
    not hasattr(os, "memfd_create") or not Path("/proc/self/fd").is_dir(),
    reason="sealed executable launch requires Linux memfd and procfs",
)


class FakeProcess:
    def __init__(self, exit_code: int | None = None) -> None:
        self.pid = 4242
        self.exit_code = exit_code

    def poll(self) -> int | None:
        return self.exit_code

    def wait(self, timeout: float | None = None) -> int:
        if self.exit_code is None:
            raise subprocess.TimeoutExpired("proxy", timeout)
        return self.exit_code


def _capability(binary: Path) -> ProxyExecutableCapability:
    metadata = binary.stat()
    return ProxyExecutableCapability(
        canonical_path=binary.resolve(),
        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        version=(1, 26, 1),
        device=metadata.st_dev,
        inode=metadata.st_ino,
        size=metadata.st_size,
        mode=metadata.st_mode,
    )


def _lease(socket_dir: Path, binary: Path) -> ProxyLease:
    return ProxyLease(
        socket_dir=socket_dir,
        connection_uri="postgresql://coordinator-only.invalid/shadow",
        cleanup_required=True,
        executable=_capability(binary),
    )


def test_launch_uses_two_sealed_descriptors(tmp_path: Path) -> None:
    socket_dir = tmp_path / "socket"
    socket_dir.mkdir(mode=0o700)
    socket_dir.chmod(0o700)
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(0o700)
    observed: dict[str, object] = {}
    process = FakeProcess(exit_code=0)

    def factory(
        args: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        close_fds: bool,
        pass_fds: Sequence[int],
        start_new_session: bool,
    ) -> FakeProcess:
        del cwd, env, stdin, stdout, stderr, close_fds, start_new_session
        observed.update(args=tuple(args), pass_fds=tuple(pass_fds))
        return process

    running = LocalProxyLifecycle().start(
        _lease(socket_dir, binary), b"[pgbouncer]\nlisten_addr =\n", process_factory=factory
    )
    try:
        args = observed["args"]
        pass_fds = observed["pass_fds"]
        assert isinstance(args, tuple)
        assert isinstance(pass_fds, tuple)
        assert len(pass_fds) == 2
        assert args[0] == f"/proc/self/fd/{pass_fds[1]}"
        assert args[2] == f"/proc/self/fd/{pass_fds[0]}"
        assert str(binary) not in repr(args)
    finally:
        LocalProxyLifecycle().stop(running)


def test_changed_binary_is_refused_before_process_start(tmp_path: Path) -> None:
    socket_dir = tmp_path / "socket"
    socket_dir.mkdir(mode=0o700)
    socket_dir.chmod(0o700)
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(0o700)
    lease = _lease(socket_dir, binary)
    binary.write_bytes(b"#!/bin/sh\nexit 1\n")
    binary.chmod(0o700)
    called = False

    def factory(
        args: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        close_fds: bool,
        pass_fds: Sequence[int],
        start_new_session: bool,
    ) -> FakeProcess:
        nonlocal called
        del args, cwd, env, stdin, stdout, stderr, close_fds, pass_fds, start_new_session
        called = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="identity changed|bytes changed"):
        LocalProxyLifecycle().start(
            lease,
            b"[pgbouncer]\nlisten_addr =\n",
            process_factory=factory,
        )
    assert called is False


def test_cleanup_failure_remains_retryable(tmp_path: Path) -> None:
    running = RunningProxy(
        socket_dir=tmp_path,
        socket_path=tmp_path / ".s.PGSQL.6432",
        process=FakeProcess(),
        started_monotonic=1.0,
    )
    lifecycle = LocalProxyLifecycle()
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        lifecycle.stop(running)
    assert running.closed is False
    running.process.exit_code = 0
    lifecycle.stop(running)
    assert running.closed is True
