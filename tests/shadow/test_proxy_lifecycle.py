"""Lifecycle tests for the capability-bound local proxy (issue #121 step 5)."""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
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


def _factory(process: FakeProcess, observed: dict[str, Any]) -> Any:
    def create(argv: list[str], **kwargs: Any) -> FakeProcess:
        observed["argv"] = argv
        observed.update(kwargs)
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


def test_non_linux_refuses_before_process_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Windows")
    called = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal called
        called = True
        return FakeProcess()

    executable = _executable(tmp_path / "pgbouncer")
    with pytest.raises(SandboxUnavailableError, match="requires Linux"):
        LocalProxyLifecycle().start(
            _lease(tmp_path, executable), b"config", process_factory=factory
        )
    assert called is False


@linux_memfd
def test_launch_uses_sealed_descriptor_not_mutable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    observed: dict[str, Any] = {}
    process = FakeProcess()

    running = LocalProxyLifecycle().start(
        _lease(socket_dir, executable),
        b"[pgbouncer]\nlisten_addr =\n",
        process_factory=_factory(process, observed),
    )
    try:
        argv = observed["argv"]
        assert argv[0].startswith("/proc/self/fd/")
        assert argv[1] == "-q"
        assert argv[2].startswith("/proc/self/fd/")
        assert str(executable) not in argv
        assert running._executable_fd in observed["pass_fds"]
        assert running._config_fd in observed["pass_fds"]
        assert observed["stdout"] is subprocess.DEVNULL
        assert observed["stderr"] is subprocess.DEVNULL
        assert observed["start_new_session"] is True
        assert observed["close_fds"] is True
        assert set(observed["env"]) <= {"PATH", "LANG", "LC_ALL", "TZ"}
        assert "coordinator-only" not in repr(observed)

        config_fd = running._config_fd
        executable_fd = running._executable_fd
        assert config_fd is not None and executable_fd is not None
        with pytest.raises(OSError):
            os.write(config_fd, b"mutate")
        with pytest.raises(OSError):
            os.write(executable_fd, b"mutate")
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
    replacement = _executable(tmp_path / "replacement", b"replacement-bytes")
    replacement.replace(executable)
    started = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="identity changed|bytes changed"):
        LocalProxyLifecycle().start(lease, b"config", process_factory=factory)
    assert started is False


@linux_memfd
def test_modified_binary_after_approval_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer", b"approved-bytes")
    lease = _lease(_private_dir(tmp_path / "socket"), executable)
    with executable.open("r+b") as handle:
        handle.seek(0)
        handle.write(b"TAMPER!!")

    with pytest.raises(SandboxUnavailableError, match="bytes changed|identity changed"):
        LocalProxyLifecycle().start(
            lease, b"config", process_factory=lambda *_a, **_k: FakeProcess()
        )


@linux_memfd
def test_missing_capability_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    lease = ProxyLease(
        socket_dir=_private_dir(tmp_path / "socket"),
        connection_uri="postgresql://coordinator-only.invalid/shadow",
        cleanup_required=True,
        executable=None,
    )
    with pytest.raises(SandboxUnavailableError, match="missing executable capability"):
        LocalProxyLifecycle().start(
            lease, b"config", process_factory=lambda *_a, **_k: FakeProcess()
        )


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
    finally:
        server.close()
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert not running.socket_path.exists()
    assert running.closed is True


@linux_memfd
def test_readiness_failure_is_cleaned_by_start_and_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    executable = _executable(tmp_path / "pgbouncer")
    socket_dir = _private_dir(tmp_path / "socket")
    process = FakeProcess(exit_code=7)

    with pytest.raises(SandboxUnavailableError, match="exited before readiness"):
        LocalProxyLifecycle().start_and_wait(
            _lease(socket_dir, executable),
            b"config",
            process_factory=_factory(process, {}),
            timeout_seconds=0.5,
        )
    assert not (socket_dir / ".s.PGSQL.6432").exists()


@linux_memfd
def test_non_socket_endpoint_refuses_without_unlinking_file(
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
    running.socket_path.write_text("attacker", encoding="utf-8")

    with pytest.raises(SandboxUnavailableError, match="not a private socket"):
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
    assert running.socket_path.read_text(encoding="utf-8") == "attacker"

    process.exit_code = 0
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        LocalProxyLifecycle().stop(running)
    running.socket_path.unlink()


@linux_memfd
def test_failed_process_cleanup_remains_retryable(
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
    calls = 0

    def flaky_terminate(_process: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise SandboxUnavailableError("bounded failure")
        process.exit_code = 0

    monkeypatch.setattr(
        "oxidelift.shadow.proxy_lifecycle._terminate_process", flaky_terminate
    )
    with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
        LocalProxyLifecycle().stop(running)
    assert running.closed is False
    assert running.process is process
    assert running._config_fd is None
    assert running._executable_fd is None

    LocalProxyLifecycle().stop(running)
    assert running.closed is True
    assert calls == 2


def test_stop_is_idempotent_for_completed_process(tmp_path: Path) -> None:
    running = RunningProxy(
        socket_dir=tmp_path,
        socket_path=tmp_path / ".s.PGSQL.6432",
        process=FakeProcess(exit_code=0),
        started_monotonic=1.0,
        _socket_removed=True,
    )
    lifecycle = LocalProxyLifecycle()
    lifecycle.stop(running)
    lifecycle.stop(running)
    assert running.closed is True
