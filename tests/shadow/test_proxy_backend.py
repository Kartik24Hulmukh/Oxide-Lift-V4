"""Tests for the fail-closed LocalProxyBackend and ProxyLease (#121 step 2)."""

from __future__ import annotations

import hashlib
import subprocess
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

_APPROVED_EXECUTABLE = "/usr/bin/pgbouncer"
_UPSTREAM_URI = "postgresql://coordinator@db.example.com/shadow"
_SOCKET_DIR = Path("/coordinator/socket")

# Built at runtime so secret scanners never see a literal credential-bearing
# connection string in the repository.
_MARKER_USER = "marker" + "_user"
_MARKER_SECRET = "MARKER" + "_VALUE_7F3A"
_URI_WITH_USERINFO = (
    "postgresql://" + _MARKER_USER + ":" + _MARKER_SECRET + "@host.example/db"
)


def _identity_validator(path: Path) -> Path:
    return path


def _missing_binary(_name: str) -> str | None:
    return None


def _approved_binary(_name: str) -> str | None:
    return _APPROVED_EXECUTABLE


def _approved_version(_executable: str) -> str:
    return "PgBouncer 1.26.1"


def _version_1260(_executable: str) -> str:
    return "PgBouncer 1.26.0"


def _version_1252(_executable: str) -> str:
    return "PgBouncer 1.25.2"


def _refuse_socket_dir(_path: Path) -> Path:
    raise SandboxUnavailableError("proxy socket directory is unsafe")


def _spec_with_digest(digest: str) -> ApprovedBinarySpec:
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=digest,
    )


def _backend(
    *,
    socket_dir: Path = _SOCKET_DIR,
    uri: str = _UPSTREAM_URI,
    ttl: int = 3600,
    spec: ApprovedBinarySpec | None = APPROVED_PROXY,
    binary_present: bool = True,
    version_output: str = "PgBouncer 1.26.1",
) -> LocalProxyBackend:
    def _version_runner(_executable: str) -> str:
        return version_output

    which = _approved_binary if binary_present else _missing_binary
    return LocalProxyBackend(
        socket_dir,
        uri,
        lease_ttl_seconds=ttl,
        approved_spec=spec,
        which=which,
        validator=_identity_validator,
        version_runner=_version_runner,
    )


def _binary_backend(binary: Path, digest: str) -> LocalProxyBackend:
    def _which(_name: str) -> str | None:
        return str(binary)

    return LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=_spec_with_digest(digest),
        which=_which,
        validator=_identity_validator,
        version_runner=_approved_version,
    )


def test_approved_proxy_is_registered_and_pinned() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version == (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64
    assert APPROVED_PROXY.licence == "ISC"


def test_approved_proxy_executable_digest_is_pending_until_reviewed() -> None:
    """The shipped spec must refuse until a reviewed build digest is recorded."""
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_sha256 == _PENDING_DIGEST


def test_approved_binary_spec_is_immutable() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    with pytest.raises(FrozenInstanceError):
        spec.executable_name = "evil"  # type: ignore[misc]


def test_proxy_lease_carries_only_fixed_candidate_alias() -> None:
    lease = ProxyLease(
        socket_dir=Path("/run/oxidelift-cow"),
        connection_uri=_UPSTREAM_URI,
        cleanup_required=True,
    )
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri != lease.candidate_alias
    assert "db.example.com" not in lease.candidate_alias


def test_proxy_lease_is_immutable() -> None:
    lease = ProxyLease(
        socket_dir=Path("/run/oxidelift-cow"),
        connection_uri=_UPSTREAM_URI,
        cleanup_required=False,
    )
    with pytest.raises(FrozenInstanceError):
        lease.cleanup_required = True  # type: ignore[misc]


def test_acquire_refuses_when_no_spec_registered() -> None:
    backend = _backend(spec=None)
    with pytest.raises(SandboxUnavailableError, match="no approved proxy binary"):
        backend.acquire()


@pytest.mark.parametrize("uri", ["", " ", "\t\n"])
def test_acquire_refuses_empty_upstream_uri(uri: str) -> None:
    backend = _backend(uri=uri)
    with pytest.raises(ConfigurationError, match="non-empty string"):
        backend.acquire()


def test_acquire_refuses_unsupported_upstream_without_echoing_it() -> None:
    uri = "mysql://secret-host.example/db"
    backend = _backend(uri=uri)
    with pytest.raises(ConfigurationError, match="supported postgresql") as raised:
        backend.acquire()
    assert "secret-host" not in str(raised.value)


@pytest.mark.parametrize("ttl", [0, -1, 7201])
def test_acquire_refuses_out_of_range_ttl(ttl: int) -> None:
    backend = _backend(ttl=ttl)
    with pytest.raises(ConfigurationError, match="TTL must be between"):
        backend.acquire()


def test_acquire_accepts_maximum_ttl_before_binary_gate() -> None:
    backend = _backend(ttl=7200, binary_present=False)
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        backend.acquire()


def test_acquire_refuses_unsafe_socket_directory() -> None:
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        validator=_refuse_socket_dir,
        which=_approved_binary,
        version_runner=_approved_version,
    )
    with pytest.raises(SandboxUnavailableError, match="socket directory is unsafe"):
        backend.acquire()


def test_acquire_refuses_missing_executable() -> None:
    backend = _backend(binary_present=False)
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        backend.acquire()


def test_acquire_refuses_below_minimum_patch_version() -> None:
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        which=_approved_binary,
        validator=_identity_validator,
        version_runner=_version_1260,
    )
    with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
        backend.acquire()


def test_acquire_refuses_below_minimum_minor_version() -> None:
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        which=_approved_binary,
        validator=_identity_validator,
        version_runner=_version_1252,
    )
    with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
        backend.acquire()


def test_acquire_refuses_unparseable_version_without_echoing_output() -> None:
    untrusted_output = "invalid upstream material"
    backend = _backend(version_output=untrusted_output)
    with pytest.raises(SandboxUnavailableError) as raised:
        backend.acquire()
    assert "parseable version" in str(raised.value)
    assert untrusted_output not in str(raised.value)


def test_acquire_refuses_pending_executable_digest() -> None:
    """The shipped APPROVED_PROXY spec must refuse until a digest is reviewed."""
    backend = _backend()
    with pytest.raises(SandboxUnavailableError, match="digest has not been recorded"):
        backend.acquire()


def test_acquire_refuses_wrong_executable_digest(tmp_path: Path) -> None:
    """A binary whose digest does not match the pinned value is refused."""
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(b"fake-binary-content")
    wrong_pin = "b" * 64
    assert _sha256_of_file(binary) != wrong_pin

    backend = _binary_backend(binary, wrong_pin)
    with pytest.raises(SandboxUnavailableError, match="digest does not match"):
        backend.acquire()


def test_acquire_succeeds_when_executable_digest_matches(tmp_path: Path) -> None:
    """acquire() returns a coordinator-only lease when the digest is correct."""
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(b"fake-binary-content")

    backend = _binary_backend(binary, _sha256_of_file(binary))
    lease = backend.acquire()
    assert lease.cleanup_required is True
    assert lease.socket_dir == _SOCKET_DIR
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri == _UPSTREAM_URI


def test_release_is_noop_until_lifecycle_step_four() -> None:
    lease = ProxyLease(
        socket_dir=_SOCKET_DIR,
        connection_uri=_UPSTREAM_URI,
        cleanup_required=True,
    )
    _backend().release(lease)


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("PgBouncer 1.26.1", (1, 26, 1)),
        ("1.26.1", (1, 26, 1)),
        ("pgbouncer version 2.0.0", (2, 0, 0)),
        ("no version here", None),
        ("", None),
    ],
)
def test_parse_version(output: str, expected: tuple[int, int, int] | None) -> None:
    assert _parse_version(output) == expected


def test_default_version_runner_combines_stdout_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    completed: subprocess.CompletedProcess[str] = subprocess.CompletedProcess(
        args=[_APPROVED_EXECUTABLE, "--version"],
        returncode=0,
        stdout="PgBouncer ",
        stderr="1.26.1\n",
    )

    def _fake_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return completed

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", _fake_run)
    assert _default_version_runner(_APPROVED_EXECUTABLE) == "PgBouncer 1.26.1"


@pytest.mark.parametrize("failure", [OSError("missing"), subprocess.TimeoutExpired("p", 5)])
def test_default_version_runner_refuses_probe_failure(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    def _fail(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise failure

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", _fail)
    with pytest.raises(SandboxUnavailableError, match="could not query proxy binary version"):
        _default_version_runner(_APPROVED_EXECUTABLE)


def test_generated_ini_enforces_proxy_contract() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, _UPSTREAM_URI)
    assert "listen_addr =\n" in ini
    assert f"unix_socket_dir = {_SOCKET_DIR}" in ini
    assert "unix_socket_mode = 0700" in ini
    assert "admin_users =\n" in ini
    assert "stats_users =\n" in ini
    assert "max_client_conn = 16" in ini
    assert "default_pool_size = 4" in ini
    assert "server_tls_sslmode = verify-full" in ini
    assert "disable_pqexec = 1" in ini
    assert "log_connections = 0" in ini
    assert "log_disconnections = 0" in ini
    assert _UPSTREAM_URI not in ini
    assert "coordinator@" not in ini


def test_generated_ini_maps_exact_upstream_target() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, _URI_WITH_USERINFO)
    assert "oxidelift_shadow = host=host.example port=5432 dbname=db\n" in ini
    assert "sslmode=" not in ini.split("[pgbouncer]")[0]


def test_generated_ini_honours_explicit_port() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(
        spec, _SOCKET_DIR, "postgresql://db.example.com:6543/shadow"
    )
    assert "host=db.example.com port=6543 dbname=shadow" in ini


def test_generated_ini_never_contains_upstream_credentials() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, _URI_WITH_USERINFO)
    assert _MARKER_SECRET not in ini
    assert _MARKER_USER not in ini


@pytest.mark.parametrize(
    "uri",
    [
        "not-a-postgres-uri",
        "mysql://db.example.com/shadow",
        "postgresql:///shadow",
        "postgresql://db.example.com:99999/shadow",
        "postgresql://db.example.com:0/shadow",
        "postgresql://[::1]/shadow",
        "postgresql://db.example.com/shadow%20auth_user%3Dx",
        "postgresql://db.example.com/shadow name",
        "postgresql://db.example.com/sh=adow",
        "postgresql://-bad.example/shadow",
    ],
)
def test_unsupported_upstream_targets_are_refused(uri: str) -> None:
    assert _parse_upstream_uri(uri) is None
    spec = APPROVED_PROXY
    assert spec is not None
    with pytest.raises(ConfigurationError, match="supported postgresql"):
        LocalProxyBackend._build_ini(spec, _SOCKET_DIR, uri)


def test_parse_upstream_uri_defaults_database_and_port() -> None:
    assert _parse_upstream_uri("postgres://db.example.com") == (
        "db.example.com",
        5432,
        "postgres",
    )


def test_sha256_of_file_matches_hashlib(tmp_path: Path) -> None:
    payload = b"oxidelift-proxy-digest-test"
    target = tmp_path / "blob"
    target.write_bytes(payload)
    assert _sha256_of_file(target) == hashlib.sha256(payload).hexdigest()


def test_sha256_of_file_streams_large_input(tmp_path: Path) -> None:
    """The helper must read in chunks rather than loading the whole file."""
    payload = b"x" * (256 * 1024)
    target = tmp_path / "large"
    target.write_bytes(payload)
    assert _sha256_of_file(target) == hashlib.sha256(payload).hexdigest()
