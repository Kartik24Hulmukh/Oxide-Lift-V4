"""Executable-approval tests for the coordinator-owned proxy launch gate."""

from __future__ import annotations

import hashlib
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.shadow.proxy_backend import (
    APPROVED_PROXY,
    ApprovedBinarySpec,
    LocalProxyBackend,
    ProxyExecutableCapability,
    ProxyLease,
    _parse_version,
)

_UPSTREAM_URI = "postgresql://coordinator@db.example.invalid/shadow"


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def _proxy(path: Path, content: bytes = b"fixture-proxy") -> Path:
    path.write_bytes(content)
    path.chmod(0o700)
    return path


def _spec(path: Path, *, digest: str | None = None) -> ApprovedBinarySpec:
    value = digest if digest is not None else hashlib.sha256(path.read_bytes()).hexdigest()
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="0" * 64,
        executable_sha256=value,
        licence="ISC",
    )


def _backend(
    tmp_path: Path,
    executable: Path,
    *,
    spec: ApprovedBinarySpec | None,
) -> LocalProxyBackend:
    return LocalProxyBackend(
        _private_dir(tmp_path / "socket"),
        _UPSTREAM_URI,
        approved_spec=spec,
        which=lambda _name: str(executable),
        validator=lambda path: path,
        version_runner=lambda _path: "PgBouncer 1.26.1",
    )


def test_production_registry_has_no_executable_digest() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_sha256 is None


def test_acquire_refuses_without_reviewed_executable_digest(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    with pytest.raises(SandboxUnavailableError, match="no reviewed proxy executable digest"):
        _backend(tmp_path, executable, spec=APPROVED_PROXY).acquire()


def test_acquire_binds_lease_to_exact_executable(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    lease = _backend(tmp_path, executable, spec=_spec(executable)).acquire()

    assert lease.executable.canonical_path == executable.resolve()
    assert lease.executable.sha256 == hashlib.sha256(executable.read_bytes()).hexdigest()
    assert lease.executable.version == (1, 26, 1)
    assert lease.executable.size == len(b"fixture-proxy")
    assert lease.connection_uri == _UPSTREAM_URI


def test_acquire_refuses_wrong_executable_digest(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    with pytest.raises(SandboxUnavailableError, match="digest is not approved"):
        _backend(tmp_path, executable, spec=_spec(executable, digest="f" * 64)).acquire()


def test_acquire_refuses_malformed_executable_digest(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    with pytest.raises(ConfigurationError, match="digest is malformed"):
        _backend(tmp_path, executable, spec=_spec(executable, digest="bad")).acquire()


def test_acquire_refuses_modified_executable(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer", b"first")
    spec = _spec(executable)
    executable.write_bytes(b"second")
    executable.chmod(0o700)
    with pytest.raises(SandboxUnavailableError, match="digest is not approved"):
        _backend(tmp_path, executable, spec=spec).acquire()


def test_acquire_refuses_missing_binary(tmp_path: Path) -> None:
    socket_dir = _private_dir(tmp_path / "socket")
    spec = ApprovedBinarySpec("pgbouncer", (1, 26, 1), "0" * 64, "1" * 64, "ISC")
    backend = LocalProxyBackend(
        socket_dir,
        _UPSTREAM_URI,
        approved_spec=spec,
        which=lambda _name: None,
        validator=lambda path: path,
        version_runner=lambda _path: "PgBouncer 1.26.1",
    )
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        backend.acquire()


def test_acquire_refuses_old_or_unparseable_version(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    spec = _spec(executable)
    for output in ("PgBouncer 1.26.0", "not-a-version"):
        backend = LocalProxyBackend(
            _private_dir(tmp_path / output.replace(" ", "-")),
            _UPSTREAM_URI,
            approved_spec=spec,
            which=lambda _name: str(executable),
            validator=lambda path: path,
            version_runner=lambda _path, value=output: value,
        )
        with pytest.raises(SandboxUnavailableError):
            backend.acquire()


def test_lease_and_capability_are_immutable(tmp_path: Path) -> None:
    executable = _proxy(tmp_path / "pgbouncer")
    lease = _backend(tmp_path, executable, spec=_spec(executable)).acquire()
    with pytest.raises(FrozenInstanceError):
        lease.connection_uri = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        lease.executable.sha256 = "0" * 64  # type: ignore[misc]


def test_parse_version() -> None:
    assert _parse_version("PgBouncer 1.26.1") == (1, 26, 1)
    assert _parse_version("bad") is None


def test_dataclasses_remain_constructible_for_typed_consumers(tmp_path: Path) -> None:
    capability = ProxyExecutableCapability(
        canonical_path=tmp_path / "proxy",
        sha256="0" * 64,
        version=(1, 26, 1),
        device=1,
        inode=2,
        size=3,
        mode=0o100700,
    )
    lease = ProxyLease(tmp_path, _UPSTREAM_URI, True, capability)
    assert lease.executable is capability
