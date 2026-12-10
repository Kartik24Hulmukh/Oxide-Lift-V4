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

from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.local_proxy import (
    APPROVED_PROXY_VERSION,
    CANDIDATE_PROXY_DATABASE,
    CANDIDATE_PROXY_ENDPOINT,
    CANDIDATE_PROXY_USER,
    LocalProxyBackend,
    ProxyBackendError,
    ProxyBinary,
    ProxyLease,
)


class FakeProcess:
    def __init__(self, *, pid: int = 4242, exit_code: int | None = None) -> None:
        self.pid = pid
        self.exit_code = exit_code
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self.exit_code

    def terminate(self) -> None:
        self.terminated = True
        self.exit_code = 0

    def kill(self) -> None:
        self.killed = True
        self.exit_code = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.exit_code is None:
            raise subprocess.TimeoutExpired("proxy", timeout)
        return self.exit_code


def _private_root(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def _approved_binary(path: Path) -> tuple[ProxyBinary, frozenset[str]]:
    path.write_bytes(b"proxy-binary")
    path.chmod(0o700)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return ProxyBinary(path.resolve(), APPROVED_PROXY_VERSION, digest), frozenset({digest})


def _require_linux_memfd() -> None:
    if platform.system() != "Linux" or not hasattr(os, "memfd_create"):
        pytest.skip("Linux memfd is required")


def _runtime_entries(runtime_root: Path) -> list[Path]:
    return list(runtime_root.iterdir())


def _assert_fd_closed(descriptor: int) -> None:
    with pytest.raises(OSError):
        os.fstat(descriptor)


def test_default_backend_refuses_every_proxy_digest(tmp_path: Path) -> None:
    executable = tmp_path / "pgbouncer"
    executable.write_bytes(b"proxy-binary")
    executable.chmod(0o700)
    backend = LocalProxyBackend(_private_root(tmp_path / "runtime"))

    with pytest.raises(ProxyBackendError, match="digest is not approved"):
        backend.inspect_binary(executable, "PgBouncer 1.26.1")


def test_inspect_binary_requires_version_and_digest(tmp_path: Path) -> None:
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    backend = LocalProxyBackend(
        _private_root(tmp_path / "runtime"), approved_digests=digests
    )

    assert backend.inspect_binary(executable, "PgBouncer 1.26.1") == binary
    with pytest.raises(ProxyBackendError, match="version is not approved"):
        backend.inspect_binary(executable, "PgBouncer 1.26.0")


def test_proxy_lease_exposes_only_fixed_non_secret_aliases(tmp_path: Path) -> None:
    lease = ProxyLease(
        runtime_dir=tmp_path,
        socket_path=tmp_path / "socket",
        process=FakeProcess(),
        started_monotonic=1.0,
    )

    assert lease.candidate_environment == {
        "OXIDELIFT_COW_ENDPOINT": CANDIDATE_PROXY_SOCKET_ALIAS,
        "OXIDELIFT_COW_USER": CANDIDATE_PROXY_USER,
        "OXIDELIFT_COW_DATABASE": CANDIDATE_PROXY_DATABASE,
    }
    assert CANDIDATE_PROXY_ENDPOINT == CANDIDATE_PROXY_SOCKET_ALIAS
    serialised_shape = repr(lease)
    for marker in (
        "postgresql://",
        "provider-secret",
        "hosted.example",
        "branch-private",
    ):
        assert marker not in serialised_shape


def test_start_passes_config_by_memfd_and_not_argv_or_env(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    backend = LocalProxyBackend(
        _private_root(tmp_path / "runtime"), approved_digests=digests
    )
    captured: dict[str, Any] = {}
    process = FakeProcess()

    def fake_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        captured["argv"] = args[0]
        captured.update(kwargs)
        return process

    secret = b"host=hosted.example password=provider-secret"
    lease = backend.start(binary, secret, process_factory=fake_factory)
    try:
        argv_text = " ".join(captured["argv"])
        env_text = repr(captured["env"])
        assert "provider-secret" not in argv_text
        assert "hosted.example" not in argv_text
        assert "provider-secret" not in env_text
        assert "hosted.example" not in env_text
        assert "/proc/self/fd/" in argv_text
        assert captured["cwd"] == lease.runtime_dir
        assert captured["start_new_session"] is True
        assert stat.S_IMODE(lease.runtime_dir.stat().st_mode) == 0o700
    finally:
        process.exit_code = 0
        backend.stop(lease)


def test_start_failure_removes_runtime_directory(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)

    def fail_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        raise OSError("synthetic startup failure")

    with pytest.raises(OSError, match="synthetic startup failure"):
        backend.start(binary, b"safe", process_factory=fail_factory)
    assert _runtime_entries(runtime_root) == []


def test_ready_closes_coordinator_configuration_descriptor(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)
    process = FakeProcess()
    captured_descriptor = -1
    server_socket: socket.socket | None = None
    socket_name = "proxy-" + "a" * 32 + ".s.PGSQL.6432"

    def ready_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        nonlocal captured_descriptor, server_socket
        captured_descriptor = int(kwargs["pass_fds"][0])
        server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server_socket.bind(str(Path(kwargs["cwd"]) / socket_name))
        (Path(kwargs["cwd"]) / socket_name).chmod(0o600)
        return process

    lease = backend.start_and_wait(
        binary,
        b"safe",
        socket_name=socket_name,
        process_factory=ready_factory,
        timeout_seconds=0.1,
    )
    try:
        assert lease.configuration_descriptor_open is False
        _assert_fd_closed(captured_descriptor)
    finally:
        if server_socket is not None:
            server_socket.close()
        process.exit_code = 0
        backend.stop(lease)
    assert _runtime_entries(runtime_root) == []


def test_early_exit_cleans_process_descriptor_and_runtime(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)
    process = FakeProcess(exit_code=1)
    captured_descriptor = -1

    def exited_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        nonlocal captured_descriptor
        captured_descriptor = int(kwargs["pass_fds"][0])
        return process

    with pytest.raises(ProxyBackendError, match="exited before readiness"):
        backend.start_and_wait(
            binary,
            b"safe",
            process_factory=exited_factory,
            timeout_seconds=0.1,
        )
    _assert_fd_closed(captured_descriptor)
    assert _runtime_entries(runtime_root) == []


def test_non_socket_refusal_cleans_process_descriptor_and_runtime(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)
    process = FakeProcess()
    captured_descriptor = -1
    socket_name = "proxy-" + "b" * 32 + ".s.PGSQL.6432"

    def non_socket_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        nonlocal captured_descriptor
        captured_descriptor = int(kwargs["pass_fds"][0])
        (Path(kwargs["cwd"]) / socket_name).write_text("not a socket", encoding="utf-8")
        return process

    with pytest.raises(ProxyBackendError, match="not a Unix socket"):
        backend.start_and_wait(
            binary,
            b"safe",
            socket_name=socket_name,
            process_factory=non_socket_factory,
            timeout_seconds=0.1,
        )
    _assert_fd_closed(captured_descriptor)
    assert process.terminated is True
    assert _runtime_entries(runtime_root) == []


def test_broad_socket_permissions_clean_process_descriptor_and_runtime(
    tmp_path: Path,
) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)
    process = FakeProcess()
    captured_descriptor = -1
    server_socket: socket.socket | None = None
    socket_name = "proxy-" + "c" * 32 + ".s.PGSQL.6432"

    def broad_socket_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        nonlocal captured_descriptor, server_socket
        captured_descriptor = int(kwargs["pass_fds"][0])
        server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        socket_path = Path(kwargs["cwd"]) / socket_name
        server_socket.bind(str(socket_path))
        socket_path.chmod(0o666)
        return process

    try:
        with pytest.raises(ProxyBackendError, match="permissions are too broad"):
            backend.start_and_wait(
                binary,
                b"safe",
                socket_name=socket_name,
                process_factory=broad_socket_factory,
                timeout_seconds=0.1,
            )
    finally:
        if server_socket is not None:
            server_socket.close()
    _assert_fd_closed(captured_descriptor)
    assert process.terminated is True
    assert _runtime_entries(runtime_root) == []


def test_startup_timeout_cleans_process_descriptor_and_runtime(tmp_path: Path) -> None:
    _require_linux_memfd()
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)
    process = FakeProcess()
    captured_descriptor = -1

    def never_ready_factory(*args: Any, **kwargs: Any) -> FakeProcess:
        nonlocal captured_descriptor
        captured_descriptor = int(kwargs["pass_fds"][0])
        return process

    with pytest.raises(ProxyBackendError, match="startup timed out"):
        backend.start_and_wait(
            binary,
            b"safe",
            process_factory=never_ready_factory,
            timeout_seconds=0.0,
        )
    _assert_fd_closed(captured_descriptor)
    assert process.terminated is True
    assert _runtime_entries(runtime_root) == []


def test_stop_is_idempotent_and_removes_runtime(tmp_path: Path) -> None:
    root = _private_root(tmp_path / "runtime")
    runtime = root / ("run-" + "d" * 32)
    _private_root(runtime)
    process = FakeProcess(exit_code=0)
    lease = ProxyLease(
        runtime_dir=runtime,
        socket_path=runtime / ("proxy-" + "e" * 32 + ".s.PGSQL.6432"),
        process=process,
        started_monotonic=1.0,
    )
    backend = LocalProxyBackend(root)

    backend.stop(lease)
    backend.stop(lease)
    assert lease.closed is True
    assert not runtime.exists()


def test_runtime_root_requires_linux_and_private_permissions(tmp_path: Path) -> None:
    root = tmp_path / "runtime"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    backend = LocalProxyBackend(root)

    with pytest.raises(ProxyBackendError) as error:
        backend.create_runtime_dir()
    assert str(error.value) in {
        "local proxy backend requires Linux",
        "local proxy runtime root must have mode 0700",
        "local proxy runtime root ownership is invalid",
    }
