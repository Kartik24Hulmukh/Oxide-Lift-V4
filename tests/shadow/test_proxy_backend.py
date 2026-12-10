"""Tests for the fail-closed LocalProxyBackend and ProxyLease (#121 step 2)."""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Sequence
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import (
    _PENDING_DIGEST,
    APPROVED_PROXY,
    ApprovedBinarySpec,
    LocalProxyBackend,
    ProxyLease,
    _default_version_runner,
    _parse_upstream_uri,
    _parse_version,
    _sha256_of_file,
)

_UPSTREAM_URI = "postgresql://coordinator@db.example.com/shadow"
_SOCKET_DIR = Path("/coordinator/socket")
_MARKER_USER = "marker" + "_user"
_MARKER_SECRET = "MARKER" + "_VALUE_7F3A"
_URI_WITH_USERINFO = (
    "postgresql://" + _MARKER_USER + ":" + _MARKER_SECRET + "@host.example/db"
)


def _identity_validator(path: Path) -> Path:
    return path


def _missing_binary(_name: str) -> str | None:
    return None


def _spec_with_digest(digest: str) -> ApprovedBinarySpec:
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=digest,
    )


def _binary_backend(
    binary: Path,
    digest: str,
    *,
    version: str = "PgBouncer 1.26.1",
    returncode: int = 0,
) -> LocalProxyBackend:
    def which(_name: str) -> str | None:
        return str(binary)

    def version_runner(
        _args: Sequence[str], *, pass_fds: Sequence[int], timeout: int
    ) -> subprocess.CompletedProcess[str]:
        del pass_fds, timeout
        return subprocess.CompletedProcess([], returncode, stdout=version, stderr="")

    return LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=_spec_with_digest(digest),
        which=which,
        validator=_identity_validator,
        descriptor_version_runner=version_runner,
    )


def _write_executable(path: Path, payload: bytes = b"fake-binary-content") -> bytes:
    path.write_bytes(payload)
    path.chmod(0o700)
    return payload


def test_approved_proxy_is_registered_and_pinned() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version == (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64
    assert APPROVED_PROXY.licence == "ISC"
    assert APPROVED_PROXY.executable_sha256 == _PENDING_DIGEST


def test_approved_binary_spec_and_proxy_lease_are_immutable() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    with pytest.raises(FrozenInstanceError):
        spec.executable_name = "evil"  # type: ignore[misc]
    lease = ProxyLease(_SOCKET_DIR, _UPSTREAM_URI, True)
    with pytest.raises(FrozenInstanceError):
        lease.cleanup_required = False  # type: ignore[misc]


def test_proxy_lease_carries_only_fixed_candidate_alias() -> None:
    lease = ProxyLease(_SOCKET_DIR, _UPSTREAM_URI, True)
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert "db.example.com" not in lease.candidate_alias


def test_acquire_refuses_unregistered_missing_and_pending_binary(tmp_path: Path) -> None:
    with pytest.raises(SandboxUnavailableError, match="no approved proxy"):
        LocalProxyBackend(_SOCKET_DIR, _UPSTREAM_URI, approved_spec=None).acquire()
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        LocalProxyBackend(
            _SOCKET_DIR, _UPSTREAM_URI, which=_missing_binary, validator=_identity_validator
        ).acquire()
    binary = tmp_path / "pgbouncer"
    _write_executable(binary)
    with pytest.raises(SandboxUnavailableError, match="digest has not been recorded"):
        LocalProxyBackend(
            _SOCKET_DIR,
            _UPSTREAM_URI,
            which=lambda _name: str(binary),
            validator=_identity_validator,
        ).acquire()


@pytest.mark.parametrize("uri", ["", " ", "\t\n"])
def test_acquire_refuses_empty_upstream_uri(uri: str) -> None:
    with pytest.raises(ConfigurationError, match="non-empty string"):
        LocalProxyBackend(_SOCKET_DIR, uri, approved_spec=None).acquire()


@pytest.mark.parametrize("ttl", [0, -1, 7201])
def test_acquire_refuses_out_of_range_ttl(ttl: int) -> None:
    with pytest.raises(ConfigurationError, match="TTL must be between"):
        LocalProxyBackend(_SOCKET_DIR, _UPSTREAM_URI, lease_ttl_seconds=ttl).acquire()


def test_acquire_refuses_wrong_and_accepts_matching_digest(tmp_path: Path) -> None:
    binary = tmp_path / "pgbouncer"
    payload = _write_executable(binary)
    with pytest.raises(SandboxUnavailableError, match="digest does not match"):
        _binary_backend(binary, "b" * 64).acquire()
    lease = _binary_backend(binary, hashlib.sha256(payload).hexdigest()).acquire()
    assert lease.executable is not None
    assert lease.executable.sha256 == hashlib.sha256(payload).hexdigest()
    assert lease.executable.version == (1, 26, 1)


def test_acquire_refuses_bad_version_and_nonzero_probe(tmp_path: Path) -> None:
    binary = tmp_path / "pgbouncer"
    payload = _write_executable(binary)
    digest = hashlib.sha256(payload).hexdigest()
    with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
        _binary_backend(binary, digest, version="PgBouncer 1.26.0").acquire()
    with pytest.raises(SandboxUnavailableError, match="version probe failed"):
        _binary_backend(binary, digest, returncode=9).acquire()


def test_default_version_runner_combines_stdout_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    completed = subprocess.CompletedProcess(
        args=["pgbouncer", "--version"], returncode=0, stdout="PgBouncer ", stderr="1.26.1\n"
    )

    def fake_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return completed

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", fake_run)
    assert _default_version_runner("pgbouncer") == "PgBouncer 1.26.1"


@pytest.mark.parametrize("failure", [OSError("missing"), subprocess.TimeoutExpired("p", 5)])
def test_default_version_runner_refuses_probe_failure(
    monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise failure

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", fail)
    with pytest.raises(SandboxUnavailableError, match="could not query proxy binary version"):
        _default_version_runner("pgbouncer")


def test_generated_ini_enforces_contract_without_credentials() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, _URI_WITH_USERINFO)
    assert "oxidelift_shadow = host=host.example port=5432 dbname=db\n" in ini
    assert "unix_socket_mode = 0700" in ini
    assert "server_tls_sslmode = verify-full" in ini
    assert "disable_pqexec = 1" in ini
    assert _MARKER_SECRET not in ini
    assert _MARKER_USER not in ini


@pytest.mark.parametrize(
    "uri",
    [
        "not-a-postgres-uri",
        "mysql://db.example.com/shadow",
        "postgresql:///shadow",
        "postgresql://db.example.com:99999/shadow",
        "postgresql://[::1]/shadow",
        "postgresql://db.example.com/shadow%20auth_user%3Dx",
        "postgresql://-bad.example/shadow",
    ],
)
def test_unsupported_upstream_targets_are_refused(uri: str) -> None:
    assert _parse_upstream_uri(uri) is None


def test_parse_helpers_and_streaming_digest(tmp_path: Path) -> None:
    assert _parse_version("PgBouncer 1.26.1") == (1, 26, 1)
    assert _parse_version("no version") is None
    assert _parse_upstream_uri("postgres://db.example.com") == (
        "db.example.com",
        5432,
        "postgres",
    )
    payload = b"x" * (256 * 1024)
    target = tmp_path / "blob"
    target.write_bytes(payload)
    assert _sha256_of_file(target) == hashlib.sha256(payload).hexdigest()
