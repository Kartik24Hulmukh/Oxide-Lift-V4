"""Tests for executable-authenticated LocalProxyBackend leases."""

from __future__ import annotations

import hashlib
import platform
import subprocess
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import (
    APPROVED_PROXY,
    ApprovedBinarySpec,
    ExecutableCapability,
    LocalProxyBackend,
    ProxyLease,
    _default_executable_validator,
    _default_version_runner,
    _parse_version,
)

_UPSTREAM_URI = "postgresql://coordinator@db.example.com/shadow"
_SOCKET_DIR = Path("/coordinator/socket")
_TEST_DIGEST = "a" * 64
_TEST_SPEC = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=(1, 26, 1),
    source_tarball_sha256="b" * 64,
    executable_sha256=_TEST_DIGEST,
    licence="ISC",
)


def _identity_validator(path: Path) -> Path:
    return path


def _missing_binary(_name: str) -> str | None:
    return None


def _approved_binary(_name: str) -> str | None:
    return "/usr/bin/pgbouncer"


def _capability(path: str, spec: ApprovedBinarySpec) -> ExecutableCapability:
    assert spec.executable_sha256 is not None
    return ExecutableCapability(
        path=Path(path),
        sha256=spec.executable_sha256,
        version=(0, 0, 0),
        device=1,
        inode=2,
        size=3,
        mode=0o100700,
    )


def _backend(
    *,
    uri: str = _UPSTREAM_URI,
    ttl: int = 3600,
    spec: ApprovedBinarySpec | None = _TEST_SPEC,
    binary_present: bool = True,
    version_output: str = "PgBouncer 1.26.1",
) -> LocalProxyBackend:
    def _version_runner(_executable: str) -> str:
        return version_output

    return LocalProxyBackend(
        _SOCKET_DIR,
        uri,
        lease_ttl_seconds=ttl,
        approved_spec=spec,
        which=_approved_binary if binary_present else _missing_binary,
        validator=_identity_validator,
        version_runner=_version_runner,
        executable_validator=_capability,
    )


def test_production_proxy_source_is_pinned_but_executable_is_not_approved() -> None:
    assert APPROVED_PROXY.source_tarball_sha256 == (
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    )
    assert APPROVED_PROXY.executable_sha256 is None
    with pytest.raises(SandboxUnavailableError, match="executable digest"):
        LocalProxyBackend(_SOCKET_DIR, _UPSTREAM_URI).acquire()


def test_approved_binary_spec_is_immutable() -> None:
    with pytest.raises(FrozenInstanceError):
        _TEST_SPEC.executable_name = "evil"


def test_proxy_lease_carries_immutable_executable_capability() -> None:
    lease = _backend().acquire()
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.executable.sha256 == _TEST_DIGEST
    assert lease.executable.version == (1, 26, 1)
    with pytest.raises(FrozenInstanceError):
        lease.executable.sha256 = "0" * 64


def test_acquire_refuses_when_no_spec_registered() -> None:
    with pytest.raises(SandboxUnavailableError, match="no approved proxy binary"):
        _backend(spec=None).acquire()


@pytest.mark.parametrize("uri", ["", " ", "\t\n"])
def test_acquire_refuses_empty_upstream_uri(uri: str) -> None:
    with pytest.raises(ConfigurationError, match="non-empty string"):
        _backend(uri=uri).acquire()


@pytest.mark.parametrize("ttl", [0, -1, 7201])
def test_acquire_refuses_out_of_range_ttl(ttl: int) -> None:
    with pytest.raises(ConfigurationError, match="TTL must be between"):
        _backend(ttl=ttl).acquire()


def test_acquire_refuses_missing_executable() -> None:
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        _backend(binary_present=False).acquire()


def test_acquire_refuses_below_minimum_version() -> None:
    with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
        _backend(version_output="PgBouncer 1.26.0").acquire()


def test_acquire_refuses_unparseable_version_without_echoing_output() -> None:
    marker = "private-upstream-marker"
    with pytest.raises(SandboxUnavailableError) as raised:
        _backend(version_output=marker).acquire()
    assert marker not in str(raised.value)


def test_default_validator_hashes_exact_regular_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    executable = tmp_path / "pgbouncer"
    content = b"reviewed-fixture-binary"
    executable.write_bytes(content)
    executable.chmod(0o700)
    spec = ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="b" * 64,
        executable_sha256=hashlib.sha256(content).hexdigest(),
        licence="ISC",
    )
    capability = _default_executable_validator(str(executable), spec)
    observed = executable.stat()
    assert capability.path == executable.resolve()
    assert capability.sha256 == spec.executable_sha256
    assert capability.device == observed.st_dev
    assert capability.inode == observed.st_ino


def test_default_validator_refuses_wrong_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    executable = tmp_path / "pgbouncer"
    executable.write_bytes(b"unapproved")
    executable.chmod(0o700)
    with pytest.raises(SandboxUnavailableError, match="digest is not approved"):
        _default_executable_validator(str(executable), _TEST_SPEC)


def test_default_validator_refuses_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    target = tmp_path / "target"
    target.write_bytes(b"target")
    target.chmod(0o700)
    link = tmp_path / "pgbouncer"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(SandboxUnavailableError, match="must not be a symlink"):
        _default_executable_validator(str(link), _TEST_SPEC)


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("PgBouncer 1.26.1", (1, 26, 1)),
        ("pgbouncer version 2.0.0", (2, 0, 0)),
        ("no version here", None),
    ],
)
def test_parse_version(output: str, expected: tuple[int, int, int] | None) -> None:
    assert _parse_version(output) == expected


def test_default_version_runner_combines_stdout_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    completed: subprocess.CompletedProcess[str] = subprocess.CompletedProcess(
        args=["pgbouncer", "--version"],
        returncode=0,
        stdout="PgBouncer ",
        stderr="1.26.1\n",
    )

    def _fake_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return completed

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", _fake_run)
    assert _default_version_runner("pgbouncer") == "PgBouncer 1.26.1"


def test_generated_ini_keeps_upstream_material_out() -> None:
    ini = LocalProxyBackend._build_ini(_TEST_SPEC, _SOCKET_DIR)
    assert "listen_addr =\n" in ini
    assert "server_tls_sslmode = verify-full" in ini
    assert "max_client_conn = 16" in ini
    assert _UPSTREAM_URI not in ini
