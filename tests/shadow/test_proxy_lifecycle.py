"""Security tests for descriptor-bound local proxy process lifecycle."""

from __future__ import annotations

import hashlib
import os
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.shadow.proxy_backend import ProxyExecutableCapability, ProxyLease
from oxidelift.shadow.proxy_lifecycle import LocalProxyLifecycle, RunningProxy

linux_memfd = pytest.mark.skipif(
    not hasattr(os, "memfd_create"), reason="Linux memfd required"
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
            raise subprocess.TimeoutExpired("proxy", timeout)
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
    metadata = path.stat()
    return ProxyExecutableCapability(
        canonical_path=path.resolve(),
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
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


def _factory(process: FakeProcess, observed: dict[str, Any]) -> Any:
    def create(argv: list[str], **kwargs: Any) -> FakeProcess:
        observed["argv"] = argv
        observed.update(kwargs)
        return process

    return create


@linux_memfd
def test_launch_uses_sealed_descriptor_not_mutable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    observed: dict[str, Any] = {}
    process = FakeProcess(exit_code=0)

    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"[pgbouncer]\nlisten_addr =\n",
        process_factory=_factory(process, observed),
    )
    try:
        argv = observed["argv"]
        assert argv[0].startswith("/proc/self/fd/")
        assert str(executable) not in argv
        assert running._executable_fd in observed["pass_fds"]
        assert running._config_fd in observed["pass_fds"]
        assert observed["stdout"] == subprocess.DEVNULL
        assert observed["stderr"] == subprocess.DEVNULL
        assert "coordinator-only" not in repr(observed)

        config_fd = running._config_fd
        executable_fd = running._executable_fd
        assert config_fd is not None and executable_fd is not None
        with pytest.raises(OSError):
            os.write(config_fd, b"mutate")
        with pytest.raises(OSError):
            os.write(executable_fd, b"mutate")
    finally:
        LocalProxyLifecycle().stop(running)
    assert running.closed


@linux_memfd
def test_replaced_path_after_approval_refuses_before_process_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer", b"approved")
    lease = _lease(_private_dir(tmp_path / "socket"), executable)
    replacement = _executable(tmp_path / "replacement", b"replacement")
    replacement.replace(executable)
    started = False

    def factory(_argv: list[str], **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="identity changed"):
        LocalProxyLifecycle().start(
            lease, b"config", process_factory=factory
        )
    assert started is False


@linux_memfd
def test_modified_binary_after_approval_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer", b"approved")
    lease = _lease(_private_dir(tmp_path / "socket"), executable)
    executable.write_bytes(b"tampered")
    executable.chmod(0o700)

    with pytest.raises(SandboxUnavailableError):
        LocalProxyLifecycle().start(lease, b"config", process_factory=lambda *_a, **_k: FakeProcess())


@linux_memfd
def test_symlink_replacement_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer", b"approved")
    lease = _lease(_private_dir(tmp_path / "socket"), executable)
    replacement = _executable(tmp_path / "other", b"approved")
    executable.unlink()
    executable.symlink_to(replacement)

    with pytest.raises(SandboxUnavailableError, match="unsafe"):
        LocalProxyLifecycle().start(lease, b"config", process_factory=lambda *_a, **_k: FakeProcess())


@linux_memfd
def test_failed_process_cleanup_remains_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    observed: dict[str, Any] = {}
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"config",
        process_factory=_factory(process, observed),
    )
    calls = 0

    def flaky_terminate(_process: FakeProcess) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise SandboxUnavailableError("bounded failure")
        process.exit_code = 0

    monkeypatch.setattr("oxidelift.shadow.proxy_lifecycle._terminate_process", flaky_terminate)
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        LocalProxyLifecycle().stop(running)
    assert running.closed is False
    assert running.process is process
    assert running._config_fd is None
    assert running._executable_fd is None

    LocalProxyLifecycle().stop(running)
    assert running.closed is True
    assert calls == 2


@linux_memfd
def test_readiness_requires_private_socket_and_releases_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"config",
        process_factory=_factory(process, {}),
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(running.socket_path))
        running.socket_path.chmod(0o600)
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
        assert running.configuration_descriptor_open is False
        assert stat.S_ISSOCK(running.socket_path.lstat().st_mode)
    finally:
        server.close()
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert running.closed is True
