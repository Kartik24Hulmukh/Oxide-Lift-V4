"""Refusal-path proofs for the Linux proxy lifecycle (issue #128 checklist).

These tests never start a real proxy. They use the typed process seam so each
refusal can be reproduced deterministically, then assert the same invariants
on every path: the coordinator configuration descriptor is closed, no socket
remains in the runtime directory, the process was asked to stop, and no
hosted-looking material appears in the raised message.
"""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.shadow.proxy_backend import ProxyLease
from oxidelift.shadow.proxy_lifecycle import LocalProxyLifecycle, RunningProxy

_HOSTED_MARKER = "hosted-marker-9f3c1e"
_UPSTREAM_URI = f"postgresql://coordinator-only.invalid/{_HOSTED_MARKER}"

linux_memfd = pytest.mark.skipif(
    not hasattr(os, "memfd_create"), reason="Linux memfd required"
)


def _timed_out(timeout: float | None) -> subprocess.TimeoutExpired:
    """Build a TimeoutExpired with a concrete timeout value.

    subprocess.TimeoutExpired requires a float; the lifecycle only inspects
    the exception type, never the recorded timeout.
    """
    return subprocess.TimeoutExpired("proxy", 0.0 if timeout is None else timeout)


class FakeProcess:
    """Process double with a controllable exit state and a termination log."""

    def __init__(self, *, pid: int = 4242, exit_code: int | None = None) -> None:
        self._pid = pid
        self.exit_code = exit_code
        self.wait_calls: list[float | None] = []

    @property
    def pid(self) -> int:
        return self._pid

    def poll(self) -> int | None:
        return self.exit_code

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls.append(timeout)
        if self.exit_code is None:
            raise _timed_out(timeout)
        return self.exit_code


class SignalResponsiveProcess(FakeProcess):
    """Process double that exits only after the lifecycle sends a signal."""

    def __init__(self, signals: list[tuple[int, int]]) -> None:
        super().__init__()
        self._signals = signals

    def wait(self, timeout: float | None = None) -> int:
        if self._signals:
            self.exit_code = -15
        return super().wait(timeout)


class StubbornProcess(FakeProcess):
    """Process double that never exits, even after SIGKILL."""

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls.append(timeout)
        raise _timed_out(timeout)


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
        connection_uri=_UPSTREAM_URI,
        cleanup_required=True,
    )


def _factory(process: FakeProcess) -> Any:
    def create(_argv: list[str], **_kwargs: Any) -> FakeProcess:
        return process

    return create


def _socket_creating_factory(
    process: FakeProcess, socket_path: Path
) -> Any:
    """Return a factory that binds the server socket after start() removes any stale one.

    LocalProxyLifecycle.start() calls _remove_socket before spawning the process, so a
    server socket created before running() will be deleted before wait_ready() polls for
    it. Binding inside the factory runs after the unlink, so wait_ready() finds the socket
    and the lifecycle proceeds to yield the RunningProxy to the with-block body.

    The caller is responsible for closing the returned server socket after the test.
    """
    servers: list[socket.socket] = []

    def create(_argv: list[str], **_kwargs: Any) -> FakeProcess:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(socket_path))
        socket_path.chmod(0o600)
        servers.append(server)
        return process

    # Expose the server list so the caller can close the socket in a finally block.
    create.servers = servers  # type: ignore[attr-defined]
    return create


def _killpg_recorder(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    signals: list[tuple[int, int]] = []

    def fake_killpg(pid: int, signum: int) -> None:
        signals.append((pid, signum))

    def resolver() -> Any:
        return fake_killpg

    monkeypatch.setattr("oxidelift.shadow.proxy_lifecycle._killpg", resolver)
    return signals


def _linux(monkeypatch: pytest.MonkeyPatch) -> None:
    def system() -> str:
        return "Linux"

    monkeypatch.setattr("platform.system", system)


def _started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, process: FakeProcess
) -> RunningProxy:
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    return LocalProxyLifecycle().start(
        _lease(socket_dir),
        b"[pgbouncer]\nlisten_addr =\n",
        executable=executable,
        process_factory=_factory(process),
    )


def _assert_torn_down(running: RunningProxy, message: str) -> None:
    assert running.configuration_descriptor_open is False
    assert not running.socket_path.exists()
    assert _HOSTED_MARKER not in message
    assert "coordinator-only" not in message


@linux_memfd
def test_startup_timeout_refuses_and_tears_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signals = _killpg_recorder(monkeypatch)
    process = FakeProcess()
    running = _started(tmp_path, monkeypatch, process)
    process.exit_code = None

    with pytest.raises(SandboxUnavailableError, match="readiness timed out") as raised:
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.05)
    assert running.configuration_descriptor_open is False

    process.exit_code = 0
    LocalProxyLifecycle().stop(running)
    _assert_torn_down(running, str(raised.value))
    assert running.closed is True
    assert signals == []


@linux_memfd
def test_start_and_wait_timeout_terminates_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signals = _killpg_recorder(monkeypatch)
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    process = SignalResponsiveProcess(signals)

    with pytest.raises(SandboxUnavailableError, match="readiness timed out") as raised:
        LocalProxyLifecycle().start_and_wait(
            _lease(socket_dir),
            b"config",
            executable=executable,
            process_factory=_factory(process),
            timeout_seconds=0.05,
        )

    assert signals and signals[0][0] == process.pid
    assert not (socket_dir / ".s.PGSQL.6432").exists()
    assert _HOSTED_MARKER not in str(raised.value)


@linux_memfd
def test_overly_broad_socket_mode_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    process = FakeProcess()
    running = _started(tmp_path, monkeypatch, process)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(running.socket_path))
        running.socket_path.chmod(0o660)
        with pytest.raises(SandboxUnavailableError, match="permissions are unsafe") as raised:
            LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
        assert running.configuration_descriptor_open is False
    finally:
        server.close()
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)

    _assert_torn_down(running, str(raised.value))


@linux_memfd
def test_symlinked_endpoint_is_refused_and_never_unlinked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    process = FakeProcess()
    running = _started(tmp_path, monkeypatch, process)

    outside = tmp_path / "outside.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(outside))
        outside.chmod(0o600)
        running.socket_path.symlink_to(outside)

        with pytest.raises(SandboxUnavailableError, match="not a Unix socket"):
            LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
        assert running.configuration_descriptor_open is False
        assert running.socket_path.is_symlink()

        process.exit_code = 0
        with pytest.raises(SandboxUnavailableError, match="cleanup failed"):
            LocalProxyLifecycle().stop(running)
        assert running.closed is True
        assert running.socket_path.is_symlink()
        assert outside.exists()
    finally:
        server.close()
        running.socket_path.unlink(missing_ok=True)


@linux_memfd
def test_start_refuses_symlinked_executable_before_process_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    real = _executable(tmp_path / "real-pgbouncer")
    link = tmp_path / "pgbouncer"
    link.symlink_to(real)
    started = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    # Path.resolve(strict=True) follows the link; the lifecycle still validates
    # the resolved target before process start.
    real.chmod(0o600)
    with pytest.raises(SandboxUnavailableError, match="not executable"):
        LocalProxyLifecycle().start(
            _lease(socket_dir), b"config", executable=link, process_factory=factory
        )
    assert started is False
    assert not (socket_dir / ".s.PGSQL.6432").exists()


@linux_memfd
def test_start_refuses_directory_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    directory = tmp_path / "pgbouncer"
    directory.mkdir(mode=0o700)
    started = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError, match="executable is unsafe"):
        LocalProxyLifecycle().start(
            _lease(socket_dir), b"config", executable=directory, process_factory=factory
        )
    assert started is False


@linux_memfd
@pytest.mark.parametrize(
    "config",
    [b"", b"[pgbouncer]\x00listen_addr =\n", b"x" * (64 * 1024 + 1)],
    ids=["empty", "nul-byte", "oversized"],
)
def test_start_refuses_malformed_configuration_before_process_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: bytes
) -> None:
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    started = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    with pytest.raises(ConfigurationError, match="empty, malformed, or too large"):
        LocalProxyLifecycle().start(
            _lease(socket_dir), config, executable=executable, process_factory=factory
        )
    assert started is False
    assert not (socket_dir / ".s.PGSQL.6432").exists()


@linux_memfd
def test_start_refuses_unsafe_socket_directory_without_echoing_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _linux(monkeypatch)
    broad = tmp_path / "broad"
    broad.mkdir(mode=0o755)
    broad.chmod(0o755)
    executable = _executable(tmp_path / "pgbouncer")
    started = False

    def factory(*_args: Any, **_kwargs: Any) -> FakeProcess:
        nonlocal started
        started = True
        return FakeProcess()

    with pytest.raises(SandboxUnavailableError) as raised:
        LocalProxyLifecycle().start(
            _lease(broad), b"config", executable=executable, process_factory=factory
        )
    assert started is False
    assert str(broad) not in str(raised.value)


@linux_memfd
def test_stop_reports_failed_termination_but_still_releases_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signals = _killpg_recorder(monkeypatch)
    monkeypatch.setattr(
        "oxidelift.shadow.proxy_lifecycle._PROXY_SHUTDOWN_GRACE_SECONDS",
        0.01,
    )
    process = StubbornProcess()
    running = _started(tmp_path, monkeypatch, process)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(running.socket_path))
        running.socket_path.chmod(0o600)
        LocalProxyLifecycle().wait_ready(running, timeout_seconds=0.5)
    finally:
        server.close()

    with pytest.raises(SandboxUnavailableError, match="cleanup failed") as raised:
        LocalProxyLifecycle().stop(running)

    assert [signum for _pid, signum in signals] == [15, 9]
    assert running.closed is True
    _assert_torn_down(running, str(raised.value))
    assert isinstance(raised.value.__cause__, SandboxUnavailableError)
    assert "did not terminate" in str(raised.value.__cause__)


@linux_memfd
def test_wait_ready_refuses_out_of_range_timeout_without_touching_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    process = FakeProcess()
    running = _started(tmp_path, monkeypatch, process)
    try:
        for timeout in (0.0, -1.0, 16.0):
            with pytest.raises(ConfigurationError, match="outside the allowed range"):
                LocalProxyLifecycle().wait_ready(running, timeout_seconds=timeout)
            assert running.configuration_descriptor_open is True
    finally:
        process.exit_code = 0
        LocalProxyLifecycle().stop(running)
    assert running.configuration_descriptor_open is False


@linux_memfd
def test_running_context_manager_stops_on_body_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove the context manager calls stop() even when the body raises.

    The server socket must be created INSIDE the process factory, which runs
    after LocalProxyLifecycle.start() removes any stale socket. Creating it
    before running() would cause start() to delete it, and wait_ready() would
    then time out waiting for it to reappear.
    """
    _linux(monkeypatch)
    socket_dir = _private_dir(tmp_path / "socket")
    executable = _executable(tmp_path / "pgbouncer")
    # process.exit_code = 0 so stop() can drain it without a spurious timeout.
    process = FakeProcess(exit_code=0)
    socket_path = socket_dir / ".s.PGSQL.6432"

    factory = _socket_creating_factory(process, socket_path)
    captured: RunningProxy | None = None
    try:
        with (
            pytest.raises(RuntimeError, match="replay failed"),
            LocalProxyLifecycle().running(
                _lease(socket_dir),
                b"[pgbouncer]\nlisten_addr =\n",
                executable=executable,
                process_factory=factory,
                timeout_seconds=0.5,
            ) as running,
        ):
            captured = running
            raise RuntimeError("replay failed")
    finally:
        for server in factory.servers:  # type: ignore[attr-defined]
            server.close()

    assert captured is not None
    assert captured.closed is True
    _assert_torn_down(captured, "")
