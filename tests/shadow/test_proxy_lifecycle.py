"""Lifecycle tests for the capability-bound local proxy (issue #121 step 5)."""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import ProxyExecutableCapability, ProxyLease
from oxidelift.shadow.proxy_lifecycle import (
    LocalProxyLifecycle,
    ProcessFactory,
    RunningProxy,
)

linux_memfd = pytest.mark.skipif(
    not hasattr(os, "memfd_create") or not Path("/proc/self/fd").is_dir(),
    reason="Linux memfd and procfs required",
)


class FakeProcess:
    def __init__(self, *, pid: int = 4242, exit_code: int | None = None) -> None:
        self.pid = pid
        self.exit_code = exit_code
        self.calls: list[float | None] = []

    def poll(self) -> int | None:
        return self.exit_code

    def wait(self, timeout: float | None = None) -> int:
        self.calls.append(timeout)
        if self.exit_code is None:
            raise subprocess.TimeoutExpired("proxy", 0.0 if timeout is None else timeout)
        return self.exit_code


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def _executable(path: Path, content: bytes = b"#!/bin/sh\nexit 0\n") -> Path:
    path.write_bytes(content)
    path.chmod(0o700)
    return path


def _capability(path: Path) -> ProxyExecutableCapability:
    resolved = path.resolve()
    metadata = resolved.stat()
    return ProxyExecutableCapability(
        canonical_path=resolved,
        sha256=hashlib.sha256(resolved.read_bytes()).hexdigest(),
        version=(1, 26, 1),
        device=metadata.st_dev,
        inode=metadata.st_ino,
        size=metadata.st_size,
        mode=metadata.st_mode,
    )


def _lease(socket_dir: Path, executable: Path) -> ProxyLease:
    return ProxyLease(
        socket_dir=socket_dir,
        connection_uri="postgresql://coordinator-only.invalid/shadow",
        cleanup_required=True,
        executable=_capability(executable),
    )


def _factory_for(process: FakeProcess) -> ProcessFactory:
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
        del args, cwd, env, stdin, stdout, stderr, close_fds, pass_fds, start_new_session
        return process

    return factory


def test_candidate_environment_contains_only_fixed_alias(tmp_path: Path) -> None:
    running = RunningProxy(
        socket_dir=tmp_path,
        socket_path=tmp_path / ".s.PGSQL.6432",
        process=FakeProcess(exit_code=0),
        started_monotonic=1.0,
    )
    assert running.candidate_environment == {
        "OXIDELIFT_COW_ENDPOINT": CANDIDATE_PROXY_SOCKET_ALIAS
    }
    assert "coordinator-only" not in repr(running)


def test_non_linux_refuses_before_process_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Windows")
    executable = _executable(tmp_path / "pgbouncer")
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

    with pytest.raises(SandboxUnavailableError, match="requires Linux"):
        LocalProxyLifecycle().start(
            _lease(tmp_path, executable), b"config", process_factory=factory
        )
    assert called is False


@linux_memfd
def test_launch_uses_sealed_descriptors_and_sanitised_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    observed: dict[str, object] = {}
    process = FakeProcess()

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
        del cwd, stdin
        observed.update(
            args=tuple(args),
            env=dict(env),
            stdout=stdout,
            stderr=stderr,
            close_fds=close_fds,
            pass_fds=tuple(pass_fds),
            start_new_session=start_new_session,
        )
        return process

    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"[pgbouncer]\nlisten_addr =\n",
        process_factory=factory,
    )
    try:
        args = observed["args"]
        pass_fds = observed["pass_fds"]
        assert isinstance(args, tuple) and isinstance(pass_fds, tuple)
        assert args[0] == f"/proc/self/fd/{pass_fds[1]}"
        assert args[2] == f"/proc/self/fd/{pass_fds[0]}"
        assert str(executable) not in repr(args)
        assert observed["stdout"] is subprocess.DEVNULL
        assert observed["stderr"] is subprocess.DEVNULL
        environment = observed["env"]
        assert isinstance(environment, dict)
        assert set(environment) <= {"PATH", "LANG", "LC_ALL", "TZ"}
    finally:
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert running.closed is True


@linux_memfd
def test_identity_change_before_launch_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer", b"approved")
    lease = _lease(_private_dir(tmp_path / "socket"), executable)
    replacement = _executable(tmp_path / "replacement", b"replacement")
    replacement.replace(executable)
    with pytest.raises(SandboxUnavailableError, match="identity changed|bytes changed"):
        LocalProxyLifecycle().start(lease, b"config")


@linux_memfd
def test_readiness_binds_socket_identity_and_releases_descriptors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"config",
        process_factory=_factory_for(process),
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(running.socket_path))
        running.socket_path.chmod(0o600)
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
        assert running.configuration_descriptor_open is False
        assert running.executable_descriptor_open is False
        assert running._socket_identity is not None
    finally:
        server.close()
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert not running.socket_path.exists()


@linux_memfd
def test_socket_substitution_refuses_cleanup_and_remains_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"config",
        process_factory=_factory_for(process),
    )
    first = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    first.bind(str(running.socket_path))
    running.socket_path.chmod(0o600)
    LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
    first.close()
    running.socket_path.unlink()
    replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    replacement.bind(str(running.socket_path))
    running.socket_path.chmod(0o600)
    process.exit_code = 0
    try:
        with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
            LocalProxyLifecycle().stop(running)
        assert running.closed is False
        assert running._socket_removed is False
    finally:
        replacement.close()
        running.socket_path.unlink(missing_ok=True)
        LocalProxyLifecycle().stop(running)
    assert running.closed is True


@linux_memfd
def test_runtime_directory_substitution_refuses_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"config",
        process_factory=_factory_for(process),
    )
    socket_dir.rename(tmp_path / "original-socket")
    _private_dir(socket_dir)
    process.exit_code = 0
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        LocalProxyLifecycle().stop(running)
    assert running.closed is False
    assert running._socket_removed is False


def test_stop_is_idempotent_for_completed_process(tmp_path: Path) -> None:
    socket_dir = _private_dir(tmp_path / "socket")
    running = RunningProxy(
        socket_dir=socket_dir,
        socket_path=socket_dir / ".s.PGSQL.6432",
        process=FakeProcess(exit_code=0),
        started_monotonic=1.0,
        _socket_removed=True,
    )
    lifecycle = LocalProxyLifecycle()
    lifecycle.stop(running)
    lifecycle.stop(running)
    assert running.closed is True
