"""Tests for the fail-closed LocalProxyBackend and ProxyLease (#121 step 2).

All tests run without a real PgBouncer binary. The binary check is bypassed
through monkeypatching so the full logic is exercised deterministically on
every platform.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS
from oxidelift.shadow.proxy_backend import (
    APPROVED_PROXY,
    ApprovedBinarySpec,
    LocalProxyBackend,
    ProxyLease,
    _parse_version,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_socket_dir() -> str:
    """Create a mode-0700 directory owned by the current process."""
    return tempfile.mkdtemp(prefix="oxidelift-proxy-test-")


def _fix_mode(path: str) -> None:
    os.chmod(path, 0o700)


def _backend(
    socket_dir: Path,
    uri: str = "postgresql://user:pass@host/db",
    ttl: int = 3600,
    spec: ApprovedBinarySpec | None = APPROVED_PROXY,
) -> LocalProxyBackend:
    return LocalProxyBackend(
        socket_dir,
        uri,
        lease_ttl_seconds=ttl,
        approved_spec=spec,
    )


# ---------------------------------------------------------------------------
# ApprovedBinarySpec
# ---------------------------------------------------------------------------


def test_approved_proxy_is_registered() -> None:
    assert APPROVED_PROXY is not None
    assert APPROVED_PROXY.executable_name == "pgbouncer"
    assert APPROVED_PROXY.min_version >= (1, 26, 1)
    assert len(APPROVED_PROXY.source_tarball_sha256) == 64  # hex SHA-256
    assert APPROVED_PROXY.licence == "ISC"


def test_approved_binary_spec_is_immutable() -> None:
    spec = APPROVED_PROXY
    assert spec is not None
    with pytest.raises((AttributeError, TypeError)):
        spec.executable_name = "evil"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# ProxyLease
# ---------------------------------------------------------------------------


def test_proxy_lease_carries_candidate_alias() -> None:
    lease = ProxyLease(
        socket_dir=Path("/run/oxidelift-cow"),
        connection_uri="postgresql://u:p@h/db",
        cleanup_required=True,
    )
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS


def test_proxy_lease_is_immutable() -> None:
    lease = ProxyLease(
        socket_dir=Path("/tmp"),  # noqa: S108
        connection_uri="uri",
        cleanup_required=False,
    )
    with pytest.raises((AttributeError, TypeError)):
        lease.cleanup_required = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# LocalProxyBackend.acquire() — fail-closed paths
# ---------------------------------------------------------------------------


def test_acquire_refuses_when_no_spec_registered() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), spec=None)
        with pytest.raises(SandboxUnavailableError, match="no approved proxy binary"):
            backend.acquire()


def test_acquire_refuses_empty_upstream_uri() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), uri="")
        with pytest.raises(ConfigurationError, match="non-empty string"):
            backend.acquire()


def test_acquire_refuses_whitespace_upstream_uri() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), uri="   ")
        with pytest.raises(ConfigurationError, match="non-empty string"):
            backend.acquire()


def test_acquire_refuses_zero_ttl() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), ttl=0)
        with pytest.raises(ConfigurationError, match="TTL must be between"):
            backend.acquire()


def test_acquire_refuses_over_maximum_ttl() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), ttl=7201)
        with pytest.raises(ConfigurationError, match="TTL must be between"):
            backend.acquire()


def test_acquire_accepts_maximum_ttl() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d), ttl=7200)
        with patch("oxidelift.shadow.proxy_backend.shutil.which", return_value=None):
            with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
                backend.acquire()


def test_acquire_refuses_unsafe_socket_dir_mode() -> None:
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o755)  # world-readable — must be refused
        backend = _backend(Path(d))
        with pytest.raises(SandboxUnavailableError, match="mode 0700"):
            backend.acquire()


@pytest.mark.skipif(
    not hasattr(os, "geteuid"),
    reason="ownership check is POSIX-only",
)
def test_acquire_refuses_missing_executable() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d))
        with patch("oxidelift.shadow.proxy_backend.shutil.which", return_value=None):
            with pytest.raises(SandboxUnavailableError, match="not available on PATH"):
                backend.acquire()


def test_acquire_refuses_below_minimum_version() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d))
        fake_result = MagicMock()
        fake_result.stdout = "PgBouncer 1.21.0"
        fake_result.stderr = ""
        with patch("oxidelift.shadow.proxy_backend.shutil.which", return_value="/usr/bin/pgbouncer"):
            with patch(
                "oxidelift.shadow.proxy_backend.subprocess.run", return_value=fake_result
            ):
                with pytest.raises(SandboxUnavailableError, match="below the approved minimum"):
                    backend.acquire()


def test_acquire_succeeds_at_minimum_version() -> None:
    with tempfile.TemporaryDirectory() as d:
        _fix_mode(d)
        backend = _backend(Path(d))
        fake_result = MagicMock()
        fake_result.stdout = "PgBouncer 1.26.1"
        fake_result.stderr = ""
        with patch("oxidelift.shadow.proxy_backend.shutil.which", return_value="/usr/bin/pgbouncer"):
            with patch(
                "oxidelift.shadow.proxy_backend.subprocess.run", return_value=fake_result
            ):
                lease = backend.acquire()
    assert lease.cleanup_required is True
    assert lease.candidate_alias == CANDIDATE_PROXY_SOCKET_ALIAS
    assert lease.connection_uri == "postgresql://user:pass@host/db"
    # The coordinator-side URI must never equal the candidate alias.
    assert lease.connection_uri != lease.candidate_alias


# ---------------------------------------------------------------------------
# LocalProxyBackend.release() — no-op until step 4
# ---------------------------------------------------------------------------


def test_release_is_noop() -> None:
    lease = ProxyLease(
        socket_dir=Path("/tmp"),  # noqa: S108
        connection_uri="uri",
        cleanup_required=True,
    )
    backend = _backend(Path("/tmp"))  # noqa: S108
    backend.release(lease)  # must not raise


# ---------------------------------------------------------------------------
# _parse_version
# ---------------------------------------------------------------------------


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
def test_parse_version(output: str, expected: Any) -> None:
    assert _parse_version(output) == expected


# ---------------------------------------------------------------------------
# uri must not appear in candidate lease alias
# ---------------------------------------------------------------------------


def test_lease_connection_uri_does_not_equal_candidate_alias() -> None:
    """The coordinator URI and the candidate-visible alias must never match."""
    lease = ProxyLease(
        socket_dir=Path("/run/oxidelift-cow"),
        connection_uri="postgresql://coordinator:secret@db.example.com/prod",
        cleanup_required=True,
    )
    assert lease.connection_uri != lease.candidate_alias
    assert CANDIDATE_PROXY_SOCKET_ALIAS not in lease.connection_uri
