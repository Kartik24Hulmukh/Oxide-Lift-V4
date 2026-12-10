from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import ProxyLease
from oxidelift.shadow.proxy_lifecycle import LocalProxyLifecycle, RunningProxy


class FakeProcess:
    def __init__(self, *, pid: int = 4242, exit_code: int | None = None) -> None:
        self.pid = pid
        self.stdout = None
        self.stderr = None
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


def _executable(path: Path) -> Path:
    path.write_bytes(b"proxy")
    path.chmod(0o700)
    return path


def _lease(socket_dir: Path) -> ProxyLease:
    return ProxyLease(
        socket_dir=socket_dir,
        connection_uri="postgresql://coordinator-only.invalid/shadow",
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


def test_non_linux_refuses_before_process_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Windows")
    called = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal called
        called = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="requires Linux"):
        LocalProxyLifecycle().start(
            _lease(tmp_path / "missing"),
            b"config",
            executable=tmp_path / "missing",
            process_factory=factory,
        )

    assert called is False
    assert not (tmp_path / "missing").exists()


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_start_uses_memfd_minimal_environment_and_no_pipes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    process = FakeProcess()
    observed: dict[str, Any] = {}

    running = LocalProxyLifecycle().start(
        _lease(socket_dir),
        b"[pgbouncer]\nlisten_addr =\n",
        executable=executable,
        process_factory=_factory(process, observed),
    )
    try:
        argv = observed["argv"]
        kwargs = observed["kwargs"]
        assert argv[0] == str(executable.resolve())
        assert argv[1] == "-q"
        assert argv[2].startswith("/proc/self/fd/")
        assert "coordinator-only" not in repr(argv)
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["stdout"] is subprocess.DEVNULL
        assert kwargs["stderr"] is subprocess.DEVNULL
        assert kwargs["start_new_session"] is True
        assert kwargs["close_fds"] is True
        assert tuple(kwargs["pass_fds"]) == (running._config_fd,)
        assert set(kwargs["env"]) <= {"PATH", "LANG", "LC_ALL", "TZ"}
    finally:
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_wait_ready_accepts_private_unix_socket_and_closes_config_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    process = FakeProcess()
    observed: dict[str, Any] = {}
    running = LocalProxyLifecycle().start(
        _lease(socket_dir),
        b"config",
        executable=executable,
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

    assert not running.socket_path.exists()
    assert running.closed is True


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_readiness_failure_closes_fd_and_is_cleaned_by_start_and_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    process = FakeProcess(exit_code=7)
    observed: dict[str, Any] = {}

    with pytest.raises(SandboxUnavailableError, match="exited before readiness"):
        LocalProxyLifecycle().start_and_wait(
            _lease(socket_dir),
            b"config",
            executable=executable,
            process_factory=_factory(process, observed),
            timeout_seconds=0.5,
        )

    assert not (socket_dir / ".s.PGSQL.6432").exists()


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux memfd required")
def test_non_socket_endpoint_refuses_without_unlinking_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    process = FakeProcess()
    observed: dict[str, Any] = {}
    running = LocalProxyLifecycle().start(
        _lease(socket_dir),
        b"config",
        executable=executable,
        process_factory=_factory(process, observed),
    )
    running.socket_path.write_text("attacker", encoding="utf-8")

    with pytest.raises(SandboxUnavailableError, match="not a Unix socket"):
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)

    assert running.socket_path.read_text(encoding="utf-8") == "attacker"
    running.socket_path.unlink()
    process.exit_code = 0
    LocalProxyLifecycle().stop(running)


def test_stop_is_idempotent_for_completed_process(tmp_path: Path) -> None:
    running = RunningProxy(
        socket_dir=tmp_path,
        socket_path=tmp_path / ".s.PGSQL.6432",
        process=FakeProcess(exit_code=0),
        started_monotonic=1.0,
    )

    lifecycle = LocalProxyLifecycle()
    lifecycle.stop(running)
    lifecycle.stop(running)

    assert running.closed is True
