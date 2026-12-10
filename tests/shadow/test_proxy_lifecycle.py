from __future__ import annotations

import hashlib
import os
import platform
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import ExecutableCapability, ProxyLease
from oxidelift.shadow.proxy_lifecycle import LocalProxyLifecycle, RunningProxy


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


def _executable(path: Path, content: bytes = b"reviewed-proxy") -> ExecutableCapability:
    path.write_bytes(content)
    path.chmod(0o700)
    observed = path.stat()
    return ExecutableCapability(
        path=path.resolve(),
        sha256=hashlib.sha256(content).hexdigest(),
        version=(1, 26, 1),
        device=observed.st_dev,
        inode=observed.st_ino,
        size=observed.st_size,
        mode=observed.st_mode,
    )


def _lease(socket_dir: Path, capability: ExecutableCapability) -> ProxyLease:
    return ProxyLease(
        socket_dir=socket_dir,
        connection_uri="postgresql://coordinator-only.invalid/shadow",
        executable=capability,
        cleanup_required=True,
    )


def _factory(process: FakeProcess, observed: dict[str, Any]) -> Any:
    def create(argv: list[str], **kwargs: Any) -> FakeProcess:
        observed["argv"] = argv
        observed["kwargs"] = kwargs
        return process

    return create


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


def test_non_linux_refuses_before_mutation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    with pytest.raises(SandboxUnavailableError, match="requires Linux"):
        LocalProxyLifecycle().start(
            _lease(tmp_path / "missing", _executable(tmp_path / "proxy")),
            b"config",
        )
    assert not (tmp_path / "missing").exists()


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_start_launches_opened_executable_fd_and_sealed_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    capability = _executable(tmp_path / "pgbouncer")
    process = FakeProcess()
    observed: dict[str, Any] = {}

    running = LocalProxyLifecycle().start(
        _lease(socket_dir, capability),
        b"[pgbouncer]\nlisten_addr =\n",
        process_factory=_factory(process, observed),
    )
    try:
        argv = observed["argv"]
        kwargs = observed["kwargs"]
        assert argv[0].startswith("/proc/self/fd/")
        assert argv[0] != str(capability.path)
        assert argv[2].startswith("/proc/self/fd/")
        assert "coordinator-only" not in repr(argv)
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["stdout"] is subprocess.DEVNULL
        assert kwargs["stderr"] is subprocess.DEVNULL
        assert len(tuple(kwargs["pass_fds"])) == 2
        assert tuple(kwargs["pass_fds"])[1] == running._config_fd
        assert set(kwargs["env"]) <= {"PATH", "LANG", "LC_ALL", "TZ"}
    finally:
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_replaced_executable_is_refused_before_process_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    path = tmp_path / "pgbouncer"
    capability = _executable(path)
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"different-proxy")
    replacement.chmod(0o700)
    replacement.replace(path)
    called = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal called
        called = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="identity changed"):
        LocalProxyLifecycle().start(
            _lease(socket_dir, capability),
            b"config",
            process_factory=factory,
        )
    assert called is False


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_modified_executable_content_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    path = tmp_path / "pgbouncer"
    capability = _executable(path, b"approved-content")
    path.write_bytes(b"modified-content")
    path.chmod(0o700)
    with pytest.raises(SandboxUnavailableError, match="digest changed"):
        LocalProxyLifecycle().start(_lease(socket_dir, capability), b"config")


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_wait_ready_accepts_private_socket_and_closes_config_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess()
    observed: dict[str, Any] = {}
    running = LocalProxyLifecycle().start(
        _lease(socket_dir, _executable(tmp_path / "pgbouncer")),
        b"config",
        process_factory=_factory(process, observed),
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(running.socket_path))
        running.socket_path.chmod(0o600)
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
        assert running.configuration_descriptor_open is False
    finally:
        server.close()
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert running.closed is True


def test_stop_remains_retryable_after_termination_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    running = RunningProxy(
        socket_dir=tmp_path,
        socket_path=tmp_path / ".s.PGSQL.6432",
        process=FakeProcess(),
        started_monotonic=1.0,
        _socket_removed=True,
    )
    attempts = 0

    def flaky_terminate(process: FakeProcess) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise SandboxUnavailableError("bounded failure")
        process.exit_code = 0

    monkeypatch.setattr(
        "oxidelift.shadow.proxy_lifecycle._terminate_process", flaky_terminate
    )
    lifecycle = LocalProxyLifecycle()
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        lifecycle.stop(running)
    assert running.closed is False
    lifecycle.stop(running)
    assert running.closed is True
    assert attempts == 2


def test_capability_mode_is_regular_executable(tmp_path: Path) -> None:
    capability = _executable(tmp_path / "proxy")
    assert stat.S_ISREG(capability.mode)
    assert capability.mode & 0o111
