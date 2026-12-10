"""Executable approval and upstream-boundary tests for the proxy launch gate."""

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
    DescriptorVersionRunner,
    LocalProxyBackend,
    ProxyExecutableCapability,
    ProxyLease,
    _default_descriptor_version_runner,
    _parse_upstream_uri,
    _parse_version,
    _sha256_of_file,
)

_UPSTREAM_URI = "postgresql://coordinator@db.example.com/shadow"
_SOCKET_DIR = Path("/coordinator/socket")

posix_only = pytest.mark.skipif(
    os.name != "posix", reason="POSIX executable mode bits required"
)
linux_procfs = pytest.mark.skipif(
    not Path("/proc/self/fd").is_dir(), reason="Linux procfs descriptor probe required"
)


class VersionResult:
    returncode = 0
    stdout = "PgBouncer 1.26.1\n"
    stderr = ""


class FailedVersionResult:
    returncode = 9
    stdout = "PgBouncer 1.26.1\n"
    stderr = "deceptive output must not authorise the executable"


def _identity_validator(path: Path) -> Path:
    return path


def _spec(path: Path, digest: str | None = None) -> ApprovedBinarySpec:
    approved = digest if digest is not None else hashlib.sha256(path.read_bytes()).hexdigest()
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=approved,
    )


def _executable(path: Path, content: bytes = b"#!/bin/sh\nexit 0\n") -> Path:
    path.write_bytes(content)
    path.chmod(0o700)
    return path


def _which(path: Path) -> object:
    def resolve(_name: str) -> str | None:
        return str(path)

    return resolve


def _runner(result: object | None = None) -> DescriptorVersionRunner:
    resolved = VersionResult() if result is None else result

    def run(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> object:
        assert args[0].startswith("/proc/self/fd/")
        assert args[1:] == ["--version"]
        assert pass_fds
        assert timeout == 5
        return resolved

    return run  # type: ignore[return-value]


def _backend(
    binary: Path,
    *,
    spec: ApprovedBinarySpec | None = None,
    runner: DescriptorVersionRunner | None = None,
    uri: str = _UPSTREAM_URI,
    ttl: int = 3600,
) -> LocalProxyBackend:
    return LocalProxyBackend(
        _SOCKET_DIR,
        uri,
        lease_ttl_seconds=ttl,
        approved_spec=_spec(binary) if spec is None else spec,
        which=_which(binary),  # type: ignore[arg-type]
        validator=_identity_validator,
        descriptor_version_runner=_runner() if runner is None else runner,
    )


def test_approved_proxy_is_registered_and_pinned() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version == (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64
    assert APPROVED_PROXY.licence == "ISC"


def test_approved_proxy_executable_digest_is_pending_until_reviewed() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_sha256 == _PENDING_DIGEST


def test_approved_binary_spec_is_immutable() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    with pytest.raises(FrozenInstanceError):
        spec.executable_name = "evil"  # type: ignore[misc]


@posix_only
@linux_procfs
def test_proxy_lease_carries_only_fixed_candidate_alias(tmp_path: Path) -> None:
    executable = _executable(tmp_path / "pgbouncer")
    lease = _backend(executable).acquire()
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri != lease.candidate_alias
    assert "db.example.com" not in lease.candidate_alias
    assert lease.executable is not None


def test_proxy_lease_is_immutable() -> None:
    lease = ProxyLease(
        socket_dir=Path("/run/oxidelift-cow"),
        connection_uri=_UPSTREAM_URI,
        cleanup_required=False,
    )
    with pytest.raises(FrozenInstanceError):
        lease.cleanup_required = True  # type: ignore[misc]


def test_acquire_refuses_when_no_spec_registered(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=None,
        which=_which(binary),  # type: ignore[arg-type]
        validator=_identity_validator,
        descriptor_version_runner=_runner(),
    )
    with pytest.raises(SandboxUnavailableError, match="no approved proxy binary"):
        backend.acquire()


@pytest.mark.parametrize("uri", ["", " ", "\t\n"])
def test_acquire_refuses_empty_upstream_uri(tmp_path: Path, uri: str) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    backend = _backend(binary, uri=uri)
    with pytest.raises(ConfigurationError, match="non-empty string"):
        backend.acquire()


def test_acquire_refuses_unsupported_upstream_without_echoing_it(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    uri = "mysql://secret-host.example/db"
    backend = _backend(binary, uri=uri)
    with pytest.raises(ConfigurationError, match="supported postgresql") as raised:
        backend.acquire()
    assert "secret-host" not in str(raised.value)


@pytest.mark.parametrize("ttl", [0, -1, 7201])
def test_acquire_refuses_out_of_range_ttl(tmp_path: Path, ttl: int) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    backend = _backend(binary, ttl=ttl)
    with pytest.raises(ConfigurationError, match="TTL must be between"):
        backend.acquire()


def test_acquire_accepts_maximum_ttl_before_binary_gate(tmp_path: Path) -> None:
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        lease_ttl_seconds=7200,
        approved_spec=_spec(tmp_path / "missing", "a" * 64),
        which=lambda _name: None,
        validator=_identity_validator,
        descriptor_version_runner=_runner(),
    )
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        backend.acquire()


def test_acquire_refuses_unsafe_socket_directory(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")

    def refuse(_path: Path) -> Path:
        raise SandboxUnavailableError("proxy socket directory is unsafe")

    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=_spec(binary),
        which=_which(binary),  # type: ignore[arg-type]
        validator=refuse,
        descriptor_version_runner=_runner(),
    )
    with pytest.raises(SandboxUnavailableError, match="socket directory is unsafe"):
        backend.acquire()


def test_acquire_refuses_missing_executable(tmp_path: Path) -> None:
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=_spec(tmp_path / "missing", "a" * 64),
        which=lambda _name: None,
        validator=_identity_validator,
        descriptor_version_runner=_runner(),
    )
    with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
        backend.acquire()


def test_acquire_refuses_pending_executable_digest(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    backend = _backend(binary, spec=APPROVED_PROXY)
    with pytest.raises(SandboxUnavailableError, match="digest has not been recorded"):
        backend.acquire()


def test_acquire_refuses_malformed_executable_digest(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    spec = _spec(binary, "not-a-sha")
    backend = _backend(binary, spec=spec)
    with pytest.raises(ConfigurationError, match="digest is malformed"):
        backend.acquire()


@posix_only
def test_acquire_refuses_wrong_executable_digest(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer", b"fake-binary-content")
    wrong_pin = "b" * 64
    assert _sha256_of_file(binary) != wrong_pin
    backend = _backend(binary, spec=_spec(binary, wrong_pin))
    with pytest.raises(SandboxUnavailableError, match="digest does not match"):
        backend.acquire()


@posix_only
@linux_procfs
def test_acquire_succeeds_when_executable_digest_matches(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer", b"fake-binary-content")
    lease = _backend(binary).acquire()
    assert lease.cleanup_required is True
    assert lease.socket_dir == _SOCKET_DIR
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri == _UPSTREAM_URI
    assert lease.executable == ProxyExecutableCapability(
        canonical_path=binary.resolve(strict=True),
        sha256=_sha256_of_file(binary),
        version=(1, 26, 1),
        device=binary.stat().st_dev,
        inode=binary.stat().st_ino,
        size=binary.stat().st_size,
        mode=binary.stat().st_mode,
    )


@posix_only
def test_acquire_refuses_symlinked_executable(tmp_path: Path) -> None:
    target = _executable(tmp_path / "real-pgbouncer")
    link = tmp_path / "pgbouncer"
    link.symlink_to(target)
    backend = _backend(link, spec=_spec(target))
    with pytest.raises(SandboxUnavailableError, match="executable is unsafe"):
        backend.acquire()


@posix_only
def test_acquire_refuses_non_executable_file(tmp_path: Path) -> None:
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(b"proxy")
    binary.chmod(0o600)
    backend = _backend(binary, spec=_spec(binary))
    with pytest.raises(SandboxUnavailableError, match="executable is unsafe"):
        backend.acquire()


@posix_only
@linux_procfs
def test_acquire_refuses_below_minimum_patch_version(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")

    class OldVersion:
        returncode = 0
        stdout = "PgBouncer 1.26.0"
        stderr = ""

    backend = _backend(binary, runner=_runner(OldVersion()))
    with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
        backend.acquire()


@posix_only
@linux_procfs
def test_acquire_refuses_failed_descriptor_version_probe(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    backend = _backend(binary, runner=_runner(FailedVersionResult()))
    with pytest.raises(SandboxUnavailableError, match="version probe failed"):
        backend.acquire()


@posix_only
@linux_procfs
def test_acquire_refuses_changed_bytes_after_version_probe(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer", b"original")

    def mutate(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> VersionResult:
        del args, pass_fds, timeout
        binary.write_bytes(b"replaced")
        binary.chmod(0o700)
        return VersionResult()

    backend = _backend(binary, runner=mutate)
    with pytest.raises(SandboxUnavailableError, match="bytes changed"):
        backend.acquire()


@posix_only
@linux_procfs
def test_acquire_refuses_identity_change_after_version_probe(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer", b"original")

    def replace(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> VersionResult:
        del args, pass_fds, timeout
        replacement = tmp_path / "replacement"
        replacement.write_bytes(b"original")
        replacement.chmod(0o700)
        replacement.replace(binary)
        return VersionResult()

    backend = _backend(binary, runner=replace)
    with pytest.raises(SandboxUnavailableError, match="identity changed"):
        backend.acquire()


def test_release_is_noop_until_lifecycle_step_four() -> None:
    lease = ProxyLease(
        socket_dir=_SOCKET_DIR,
        connection_uri=_UPSTREAM_URI,
        cleanup_required=True,
    )
    LocalProxyBackend(_SOCKET_DIR, _UPSTREAM_URI).release(lease)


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


def test_default_descriptor_version_runner_combines_stdout_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    completed: subprocess.CompletedProcess[str] = subprocess.CompletedProcess(
        args=["/proc/self/fd/7", "--version"],
        returncode=0,
        stdout="PgBouncer ",
        stderr="1.26.1\n",
    )

    def fake_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return completed

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", fake_run)
    output = _default_descriptor_version_runner(
        ["/proc/self/fd/7", "--version"], pass_fds=(7,), timeout=5
    )
    assert output.stdout + output.stderr == "PgBouncer 1.26.1\n"


@pytest.mark.parametrize("failure", [OSError("missing"), subprocess.TimeoutExpired("p", 5)])
def test_default_descriptor_version_runner_refuses_probe_failure(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise failure

    monkeypatch.setattr("oxidelift.shadow.proxy_backend.subprocess.run", fail)
    with pytest.raises(SandboxUnavailableError, match="could not query"):
        _default_descriptor_version_runner(
            ["/proc/self/fd/7", "--version"], pass_fds=(7,), timeout=5
        )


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
    assert _UPSTREAM_URI not in ini
    assert "coordinator@" not in ini


def test_generated_ini_maps_exact_upstream_target() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    uri = "postgresql://marker_user:MARKER_VALUE_7F3A@host.example/db"
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, uri)
    assert "oxidelift_shadow = host=host.example port=5432 dbname=db\n" in ini
    assert "sslmode=" not in ini.split("[pgbouncer]")[0]


def test_generated_ini_honours_explicit_port() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    ini = LocalProxyBackend._build_ini(
        spec,
        _SOCKET_DIR,
        "postgresql://db.example.com:6543/shadow",
    )
    assert "host=db.example.com port=6543 dbname=shadow" in ini


def test_generated_ini_never_contains_upstream_credentials() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    user = "marker" + "_user"
    secret = "MARKER" + "_VALUE_7F3A"
    uri = f"postgresql://{user}:{secret}@host.example/db"
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, uri)
    assert secret not in ini
    assert user not in ini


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
    payload = b"x" * (256 * 1024)
    target = tmp_path / "large"
    target.write_bytes(payload)
    assert _sha256_of_file(target) == hashlib.sha256(payload).hexdigest()
