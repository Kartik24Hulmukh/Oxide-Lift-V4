"""Executable approval and upstream-boundary tests for the proxy launch gate."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Sequence
from dataclasses import FrozenInstanceError
from pathlib import Path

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
    approved = (
        digest
        if digest is not None
        else hashlib.sha256(path.read_bytes()).hexdigest()
    )
    return ApprovedBinarySpec(
        executable_name="pgbouncer",
        min_version=(1, 26, 1),
        source_tarball_sha256="a" * 64,
        licence="ISC",
        executable_sha256=approved,
    )


def _successful_descriptor_runner(
    _args: Sequence[str],
    *,
    pass_fds: Sequence[int],
    timeout: int,
) -> VersionResult:
    del pass_fds, timeout
    return VersionResult()


def _backend(
    binary: Path,
    *,
    digest: str | None = None,
    uri: str = _UPSTREAM_URI,
    descriptor_runner: DescriptorVersionRunner | None = None,
) -> LocalProxyBackend:
    return LocalProxyBackend(
        _SOCKET_DIR,
        uri,
        approved_spec=_spec(binary, digest),
        which=lambda _name: str(binary),
        validator=_identity_validator,
        descriptor_version_runner=descriptor_runner or _successful_descriptor_runner,
    )


def _fixture_binary(tmp_path: Path, content: bytes = b"fixture") -> Path:
    binary = tmp_path / "pgbouncer"
    binary.write_bytes(content)
    binary.chmod(0o700)
    return binary


def test_approved_proxy_is_registered_but_executable_digest_is_pending() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version == (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64
    assert APPROVED_PROXY.executable_sha256 == _PENDING_DIGEST


@linux_procfs
def test_proxy_capability_and_lease_are_immutable(tmp_path: Path) -> None:
    lease = _backend(_fixture_binary(tmp_path)).acquire()
    assert isinstance(lease.executable, ProxyExecutableCapability)
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    with pytest.raises(FrozenInstanceError):
        lease.cleanup_required = False  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        lease.executable.sha256 = "0" * 64  # type: ignore[union-attr,misc]


def test_acquire_refuses_pending_digest(tmp_path: Path) -> None:
    binary = _fixture_binary(tmp_path)
    pending = ApprovedBinarySpec("pgbouncer", (1, 26, 1), "a" * 64, "ISC")
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved_spec=pending,
        which=lambda _name: str(binary),
        validator=_identity_validator,
    )
    with pytest.raises(SandboxUnavailableError, match="digest has not been recorded"):
        backend.acquire()


@posix_only
def test_acquire_refuses_wrong_digest(tmp_path: Path) -> None:
    binary = _fixture_binary(tmp_path)
    with pytest.raises(SandboxUnavailableError, match="digest does not match"):
        _backend(binary, digest="b" * 64).acquire()


@linux_procfs
def test_acquire_runs_version_probe_through_open_descriptor(tmp_path: Path) -> None:
    binary = _fixture_binary(tmp_path)
    observed: dict[str, object] = {}

    def runner(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> VersionResult:
        observed["args"] = tuple(args)
        observed["pass_fds"] = tuple(pass_fds)
        observed["timeout"] = timeout
        descriptor = int(args[0].rsplit("/", 1)[1])
        assert os.fstat(descriptor).st_ino == binary.stat().st_ino
        return VersionResult()

    lease = _backend(binary, descriptor_runner=runner).acquire()
    assert lease.executable is not None
    args = observed["args"]
    assert isinstance(args, tuple)
    assert args[0].startswith("/proc/self/fd/")
    assert str(binary) not in args
    assert observed["pass_fds"]
    assert observed["timeout"] == 5


@linux_procfs
def test_nonzero_version_probe_refuses_valid_looking_output(tmp_path: Path) -> None:
    binary = _fixture_binary(tmp_path)

    def runner(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> FailedVersionResult:
        del args, pass_fds, timeout
        return FailedVersionResult()

    with pytest.raises(SandboxUnavailableError, match="version probe failed") as failure:
        _backend(binary, descriptor_runner=runner).acquire()
    assert "deceptive" not in str(failure.value)
    assert "PgBouncer" not in str(failure.value)


@linux_procfs
def test_substitution_during_version_probe_changes_neither_probe_nor_capability(
    tmp_path: Path,
) -> None:
    binary = _fixture_binary(tmp_path, b"approved")
    approved_inode = binary.stat().st_ino

    def runner(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> VersionResult:
        del pass_fds, timeout
        replacement = tmp_path / "replacement"
        replacement.write_bytes(b"replacement")
        replacement.chmod(0o700)
        replacement.replace(binary)
        descriptor = int(args[0].rsplit("/", 1)[1])
        assert os.fstat(descriptor).st_ino == approved_inode
        return VersionResult()

    lease = _backend(binary, descriptor_runner=runner).acquire()
    assert lease.executable is not None
    assert lease.executable.inode == approved_inode
    assert lease.executable.sha256 == hashlib.sha256(b"approved").hexdigest()
    assert binary.read_bytes() == b"replacement"


@posix_only
def test_symlink_and_non_executable_files_are_refused(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"fixture")
    target.chmod(0o700)
    link = tmp_path / "pgbouncer"
    link.symlink_to(target)
    with pytest.raises(SandboxUnavailableError, match="unsafe"):
        _backend(link).acquire()

    plain = tmp_path / "plain"
    plain.write_bytes(b"fixture")
    plain.chmod(0o600)
    with pytest.raises(SandboxUnavailableError, match="unsafe"):
        _backend(plain).acquire()


def test_upstream_mapping_remains_value_free_and_strict(tmp_path: Path) -> None:
    binary = _fixture_binary(tmp_path)
    assert _parse_upstream_uri("postgresql://db.example.com:6543/shadow") == (
        "db.example.com",
        6543,
        "shadow",
    )
    for uri in ("mysql://host/db", "postgresql:///db", "postgresql://[::1]/db"):
        with pytest.raises(ConfigurationError, match="supported postgresql"):
            _backend(binary, uri=uri).acquire()


def test_generated_ini_never_contains_upstream_credentials() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    marker_user = "marker" + "_user"
    marker_secret = "MARKER" + "_VALUE_7F3A"
    uri = f"postgresql://{marker_user}:{marker_secret}@host.example/db"
    ini = LocalProxyBackend._build_ini(spec, _SOCKET_DIR, uri)
    assert marker_secret not in ini
    assert marker_user not in ini
    assert "oxidelift_shadow = host=host.example port=5432 dbname=db" in ini
    assert "server_tls_sslmode = verify-full" in ini


@posix_only
def test_sha256_of_file_matches_hashlib(tmp_path: Path) -> None:
    target = tmp_path / "blob"
    target.write_bytes(b"oxidelift-proxy-digest-test")
    target.chmod(0o700)
    assert _sha256_of_file(target) == hashlib.sha256(target.read_bytes()).hexdigest()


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
