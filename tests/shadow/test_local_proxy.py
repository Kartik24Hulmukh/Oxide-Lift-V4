from __future__ import annotations

import hashlib
import os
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
        upstream_tls_verified=True,
        network_isolated=True,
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


def test_start_passes_config_by_memfd_and_not_argv_or_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not hasattr(os, "memfd_create"):
        pytest.skip("Linux memfd is required")
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    backend = LocalProxyBackend(
        _private_root(tmp_path / "runtime"), approved_digests=digests
    )
    captured: dict[str, Any] = {}
    process = FakeProcess()

    def fake_factory(argv: list[str], **kwargs: Any) -> FakeProcess:
        captured["argv"] = argv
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
        monkeypatch.setattr("oxidelift.shadow.local_proxy.os.killpg", lambda *_: None)
        process.exit_code = 0
        backend.stop(lease)


def test_start_failure_removes_runtime_directory(tmp_path: Path) -> None:
    if not hasattr(os, "memfd_create"):
        pytest.skip("Linux memfd is required")
    executable = tmp_path / "pgbouncer"
    binary, digests = _approved_binary(executable)
    runtime_root = _private_root(tmp_path / "runtime")
    backend = LocalProxyBackend(runtime_root, approved_digests=digests)

    def fail_factory(argv: list[str], **kwargs: Any) -> FakeProcess:
        raise OSError("synthetic startup failure")

    with pytest.raises(OSError, match="synthetic startup failure"):
        backend.start(binary, b"safe", process_factory=fail_factory)
    assert list(runtime_root.iterdir()) == []


def test_wait_ready_rejects_non_socket_endpoint(tmp_path: Path) -> None:
    runtime = _private_root(tmp_path / "run-" + Path("a" * 32))
    socket_path = runtime / ("proxy-" + "b" * 32 + ".s.PGSQL.6432")
    socket_path.write_text("not a socket", encoding="utf-8")
    lease = ProxyLease(
        runtime_dir=runtime,
        socket_path=socket_path,
        process=FakeProcess(),
        started_monotonic=1.0,
        upstream_tls_verified=True,
        network_isolated=True,
    )
    backend = LocalProxyBackend(tmp_path)

    with pytest.raises(ProxyBackendError, match="not a Unix socket"):
        backend.wait_ready(lease, timeout_seconds=0.1)


def test_stop_is_idempotent_and_removes_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _private_root(tmp_path / "runtime")
    runtime = root / ("run-" + "c" * 32)
    _private_root(runtime)
    process = FakeProcess(exit_code=0)
    lease = ProxyLease(
        runtime_dir=runtime,
        socket_path=runtime / ("proxy-" + "d" * 32 + ".s.PGSQL.6432"),
        process=process,
        started_monotonic=1.0,
        upstream_tls_verified=True,
        network_isolated=True,
    )
    backend = LocalProxyBackend(root)

    monkeypatch.setattr("oxidelift.shadow.local_proxy.os.killpg", lambda *_: None)
    backend.stop(lease)
    backend.stop(lease)
    assert lease.closed is True
    assert not runtime.exists()


def test_runtime_root_requires_private_permissions(tmp_path: Path) -> None:
    root = tmp_path / "runtime"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    backend = LocalProxyBackend(root)

    with pytest.raises(ProxyBackendError, match="mode 0700"):
        backend.create_runtime_dir()
