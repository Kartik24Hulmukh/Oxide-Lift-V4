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


def _runner(result: VersionResult | FailedVersionResult) -> DescriptorVersionRunner:
    def run(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        capture_output: bool,
        text: bool,
        timeout: int,
        check: bool,
    ) -> VersionResult | FailedVersionResult:
        assert args[0].startswith("/proc/self/fd/")
        assert args[1] == "--version"
        assert len(pass_fds) == 1
        assert capture_output is True
        assert text is True
        assert timeout > 0
        assert check is False
        return result

    return run


def _backend(
    binary: Path,
    *,
    spec: ApprovedBinarySpec | None = None,
    result: VersionResult | FailedVersionResult | None = None,
) -> LocalProxyBackend:
    return LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved=spec if spec is not None else _spec(binary),
        which=lambda _name: str(binary),
        validator=_identity_validator,
        descriptor_version_runner=_runner(result if result is not None else VersionResult()),
    )


def test_approved_proxy_remains_pending_live_build_verification() -> None:
    assert APPROVED_PROXY.executable_sha256 == _PENDING_DIGEST


def test_proxy_lease_contains_immutable_executable_capability(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    lease = _backend(binary).acquire(ttl_seconds=60)
    assert lease.executable is not None
    assert lease.executable.canonical_path == binary.resolve()
    assert lease.executable.sha256 == hashlib.sha256(binary.read_bytes()).hexdigest()
    assert lease.executable.version == (1, 26, 1)
    assert lease.candidate_environment == {
        "OXIDELIFT_COW_ENDPOINT": CANDIDATE_PROXY_SOCKET_ALIAS
    }
    with pytest.raises(FrozenInstanceError):
        lease.executable.sha256 = "0" * 64  # type: ignore[misc]


@linux_procfs
def test_version_probe_uses_authenticated_descriptor(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    observed: list[str] = []

    def run(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        capture_output: bool,
        text: bool,
        timeout: int,
        check: bool,
    ) -> VersionResult:
        observed.extend(args)
        assert tuple(pass_fds) == (int(args[0].rsplit("/", 1)[1]),)
        assert capture_output is True and text is True and timeout > 0 and check is False
        return VersionResult()

    backend = LocalProxyBackend(
        _SOCKET_DIR,
        _UPSTREAM_URI,
        approved=_spec(binary),
        which=lambda _name: str(binary),
        validator=_identity_validator,
        descriptor_version_runner=run,
    )
    backend.acquire(ttl_seconds=60)
    assert observed[0].startswith("/proc/self/fd/")
    assert str(binary) not in observed


@linux_procfs
def test_nonzero_probe_refuses_valid_looking_version(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    with pytest.raises(SandboxUnavailableError, match="could not query"):
        _backend(binary, result=FailedVersionResult()).acquire(ttl_seconds=60)


@posix_only
def test_wrong_binary_digest_refuses(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    with pytest.raises(SandboxUnavailableError, match="digest is not approved"):
        _backend(binary, spec=_spec(binary, "0" * 64)).acquire(ttl_seconds=60)


@posix_only
def test_symlink_executable_refuses(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "real-pgbouncer")
    link = tmp_path / "pgbouncer"
    link.symlink_to(binary)
    with pytest.raises(SandboxUnavailableError, match="unsafe"):
        _backend(link, spec=_spec(binary)).acquire(ttl_seconds=60)


def test_pending_digest_refuses_before_version_probe(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    called = False

    def run(
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        capture_output: bool,
        text: bool,
        timeout: int,
        check: bool,
    ) -> VersionResult:
        nonlocal called
        called = True
        return VersionResult()

    with pytest.raises(SandboxUnavailableError, match="digest is not approved"):
        LocalProxyBackend(
            _SOCKET_DIR,
            _UPSTREAM_URI,
            approved=_spec(binary, _PENDING_DIGEST),
            which=lambda _name: str(binary),
            validator=_identity_validator,
            descriptor_version_runner=run,
        ).acquire(ttl_seconds=60)
    assert called is False


def test_ttl_outside_policy_refuses(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    with pytest.raises(ConfigurationError, match="TTL"):
        _backend(binary).acquire(ttl_seconds=7201)


def test_unsupported_upstream_uri_refuses_without_leaking_marker(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    marker = "MARKER_VALUE_7F3A"
    backend = LocalProxyBackend(
        _SOCKET_DIR,
        f"postgresql://user:{marker}@db.example.com/shadow",
        approved=_spec(binary),
        which=lambda _name: str(binary),
        validator=_identity_validator,
        descriptor_version_runner=_runner(VersionResult()),
    )
    with pytest.raises(ConfigurationError) as error:
        backend.acquire(ttl_seconds=60)
    assert marker not in str(error.value)


@pytest.mark.parametrize(
    "uri",
    [
        "http://db.example.com/shadow",
        "postgresql://db.example.com:0/shadow",
        "postgresql://db.example.com:65536/shadow",
        "postgresql://db.example.com/shadow?sslmode=disable",
        "postgresql://db.example.com/shadow#fragment",
        "postgresql://db.example.com/a/b",
    ],
)
def test_upstream_uri_boundary_refuses_unsupported_forms(uri: str) -> None:
    with pytest.raises(ConfigurationError):
        _parse_upstream_uri(uri)


def test_version_parser_is_bounded() -> None:
    assert _parse_version("PgBouncer 1.26.1") == (1, 26, 1)
    assert _parse_version("no version") is None


def test_sha256_helper_hashes_regular_bounded_file(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer", b"approved")
    assert _sha256_of_file(binary) == hashlib.sha256(b"approved").hexdigest()


def test_executable_capability_is_immutable(tmp_path: Path) -> None:
    binary = _executable(tmp_path / "pgbouncer")
    metadata = binary.stat()
    capability = ProxyExecutableCapability(
        canonical_path=binary.resolve(),
        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        version=(1, 26, 1),
        device=metadata.st_dev,
        inode=metadata.st_ino,
        size=metadata.st_size,
        mode=metadata.st_mode,
    )
    with pytest.raises(FrozenInstanceError):
        capability.version = (9, 9, 9)  # type: ignore[misc]
