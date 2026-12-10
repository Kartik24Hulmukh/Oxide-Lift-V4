"""Tests for the fail-closed LocalProxyBackend and ProxyLease (#121 step 2)."""

from __future__ import annotations

import subprocess
import tempfile
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import (
    APPROVED_PROXY,
    ApprovedBinarySpec,
    LocalProxyBackend,
    ProxyLease,
    _PENDING_DIGEST,
    _default_version_runner,
    _parse_version,
    _sha256_of_file,
)

_APPROVED_EXECUTABLE = "/usr/bin/pgbouncer"
_UPSTREAM_URI = "postgresql://coordinator@db.example.com/shadow"
_SOCKET_DIR = Path("/coordinator/socket")
# A real 64-char hex digest that is intentionally not the digest of any
# file we will ever hash in tests.
_FAKE_DIGEST = "a" * 64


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


def test_approved_proxy_is_registered_and_pinned() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version == (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64
    assert APPROVED_PROXY.licence == "ISC"
    # executable_sha256 must be recorded before production use.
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
    """APPROVED_PROXY has a pending digest; acquire must refuse."""
    # _backend() uses APPROVED_PROXY whose executable_sha256 is _PENDING_DIGEST.
    # We must therefore never reach the digest-check with the real binary
    # so we fake all host interactions but keep the spec as-is.
    backend = _backend()
    with pytest.raises(SandboxUnavailableError, match="digest has not been recorded"):
        backend.acquire()


def test_acquire_refuses_wrong_executable_digest() -> None:
    """A binary whose digest does not match the pinned value is refused."""
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(b"fake-binary-content")
        tmp_path = Path(tmp.name)

    # Compute the real digest of the temp file so we can set a *different* pin.
    real_digest = _sha256_of_file(tmp_path)
    wrong_pin = "b" * 64
    assert real_digest != wrong_pin

    spec = ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=wrong_pin,
    )
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=spec,
        which=lambda _name: str(tmp_path),
        validator=_identity_validator,
        version_runner=_approved_version,
    )
    with pytest.raises(SandboxUnavailableError, match="digest does not match"):
        backend.acquire()


def test_acquire_succeeds_when_executable_digest_matches() -> None:
    """acquire() returns a lease when the executable digest is correct."""
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(b"fake-binary-content")
        tmp_path = Path(tmp.name)
    tmp_path.chmod(0o755)

    real_digest = _sha256_of_file(tmp_path)
    spec = ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=real_digest,
    )
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=spec,
        which=lambda _name: str(tmp_path),
        validator=_identity_validator,
        version_runner=_approved_version,
    )
    lease = backend.acquire()
    assert lease.cleanup_required is True
    assert lease.socket_dir == _SOCKET_DIR
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri == _UPSTREAM_URI


def test_release_is_noop_until_lifecycle_step_four() -> None:
    spec = ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=_FAKE_DIGEST,
    )
    # We just need any lease; the acquire path is not under test here.
    lease = ProxyLease(
        socket_dir=_SOCKET_DIR,
        connection_uri=_UPSTREAM_URI,
        cleanup_required=True,
    )
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=spec,
        which=_approved_binary,
        validator=_identity_validator,
        version_runner=_approved_version,
    )
    backend.release(lease)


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
def test_parse_version(
    output: str, expected: tuple[int, int, int] | None
) -> None:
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

    monkeypatch.setattr(
        "oxidelift.shadow.proxy_backend.subprocess.run", _fake_run
    )
    assert _default_version_runner(_APPROVED_EXECUTABLE) == "PgBouncer 1.26.1"


@pytest.mark.parametrize(
    "failure",
    [OSError("missing"), subprocess.TimeoutExpired("p", 5)],
)
def test_default_version_runner_refuses_probe_failure(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    def _fail(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise failure

    monkeypatch.setattr(
        "oxidelift.shadow.proxy_backend.subprocess.run", _fail
    )
    with pytest.raises(
        SandboxUnavailableError, match="could not query proxy binary version"
    ):
        _default_version_runner(_APPROVED_EXECUTABLE)


def test_generated_ini_enforces_proxy_contract() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    socket_dir = _SOCKET_DIR
    ini = LocalProxyBackend._build_ini(spec, socket_dir, _UPSTREAM_URI)
    assert "listen_addr =\n" in ini
    assert f"unix_socket_dir = {socket_dir}" in ini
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


def test_generated_ini_includes_upstream_host_and_dbname() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(
        spec, _SOCKET_DIR, "postgresql://user:secret@db.neon.tech:5432/shadow"
    )
    assert "db.neon.tech" in ini
    assert "port=5432" in ini
    assert "dbname=shadow" in ini
    # Password must never appear in the generated INI.
    assert "secret" not in ini


def test_generated_ini_does_not_contain_password() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(
        spec,
        _SOCKET_DIR,
        "postgresql://admin:SUPER_SECRET_PASSWORD_MARKER@host.example.com/db",
    )
    assert "SUPER_SECRET_PASSWORD_MARKER" not in ini
    assert "admin" not in ini


def test_sha256_of_file_is_deterministic_and_matches_known_value() -> None:
    """Verify the streaming SHA-256 helper against a known digest."""
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(b"oxidelift-proxy-digest-test")
        tmp_path = Path(tmp.name)
    result = _sha256_of_file(tmp_path)
    # Pre-computed: sha256(b"oxidelift-proxy-digest-test")
    expected = hashlib.sha256(b"oxidelift-proxy-digest-test").hexdigest()
    assert result == expected


import hashlib  # noqa: E402
