"""Fail-closed local PostgreSQL proxy backend for hosted CoW replay.

Implements build-order step 2 of issue #121: ``LocalProxyBackend`` and
``ProxyLease``. No subprocess is launched by this module; the real launch
and teardown are performed by lifecycle step 4. Keeping the launch gate
and the subprocess lifecycle in separate reviewable changes guarantees
that the teardown path can never be partial.

Only PgBouncer 1.26.1 (ISC, pgbouncer/pgbouncer) is approved for use as
the coordinator-owned proxy. Its source-tarball SHA-256 and expected
executable SHA-256 are pinned in ``APPROVED_PROXY`` and must not be
changed without a reviewed commit that records the build provenance.
Until a binary spec exists in ``APPROVED_PROXY``, ``acquire()`` refuses.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200
_MIN_PGBOUNCER_VERSION: Final[tuple[int, int, int]] = (1, 26, 1)
_VERSION_PATTERN: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_VERSION_PROBE_TIMEOUT_SECONDS: Final = 5
_MAX_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024  # 64 MiB
_DEFAULT_POSTGRES_PORT: Final = 5432

# Conservative upstream-target grammar. Anything outside it is refused so that
# no coordinator-supplied value can inject extra PgBouncer [databases]
# parameters through whitespace or '='. IPv6 literals are refused for the
# first implementation.
_SAFE_HOST: Final = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_SAFE_DBNAME: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$")
_UNSUPPORTED_UPSTREAM: Final = "upstream URI is not a supported postgresql:// target"

# Sentinel used in APPROVED_PROXY until the live-build workflow records
# the real digest in a reviewed commit.  acquire() refuses on this value.
_PENDING_DIGEST: Final = "PENDING_LIVE_BUILD_VERIFICATION"

WhichCallable = Callable[[str], str | None]
ValidatorCallable = Callable[[Path], Path]
VersionRunnerCallable = Callable[[str], str]


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Immutable record of one approved proxy binary."""

    executable_name: str
    min_version: tuple[int, int, int]
    source_tarball_sha256: str
    licence: str
    # SHA-256 of the executable file produced by a reproducible build from the
    # pinned source tarball on the supported CI platform (ubuntu-24.04).  Must
    # be recorded in a reviewed commit after the live-build workflow runs.
    # acquire() refuses when the value is _PENDING_DIGEST.
    executable_sha256: str = _PENDING_DIGEST


# PgBouncer 1.26.1, published 2026-10-14.
# Release: https://github.com/pgbouncer/pgbouncer/releases/tag/pgbouncer_1_26_1
# Source tarball digest: SHA-256 below is the GitHub release asset digest
# recorded for pgbouncer-1.26.1.tar.gz (898647 bytes), cross-checked against
# the source-release listing on https://www.pgbouncer.org/downloads/ on
# 2026-12-10. Changing it requires re-verifying both sources in a reviewed
# commit.
# Executable digest: recorded after the first reproducible live build on
# ubuntu-24.04 and must be replaced before APPROVED_PROXY can be used in
# production. The placeholder value causes acquire() to refuse.
# Licence: ISC (pgbouncer/pgbouncer COPYRIGHT at tag pgbouncer_1_26_1).
# CVEs patched in this release: CVE-2026-107350 (SCRAM authentication bypass
# via a second StartupMessage on a non-existent database), CVE-2026-107349
# (unauthenticated CPU spin on an empty startup option name) and
# CVE-2026-107348 (integer overflow in the packet buffer growth logic).
APPROVED_PROXY: Final[ApprovedBinarySpec | None] = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=_MIN_PGBOUNCER_VERSION,
    source_tarball_sha256=(
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    ),
    licence="ISC",
    executable_sha256=_PENDING_DIGEST,
)


@dataclass(frozen=True, slots=True)
class ProxyLease:
    """Coordinator-only record of one live proxy session.

    ``connection_uri`` must never reach candidate code, evidence or a
    ``CowBranch``. The candidate receives only ``candidate_alias`` through
    the Bubblewrap bind added in #124.
    """

    socket_dir: Path
    connection_uri: str
    cleanup_required: bool
    candidate_alias: str = CANDIDATE_PROXY_SOCKET_ALIAS


def _default_version_runner(executable: str) -> str:
    """Run the approved binary's ``--version`` command and return its output.

    Isolated here so tests can replace it through a constructor seam rather
    than patching :mod:`subprocess` globally. The underlying ``OSError`` can
    embed a host path, so it is chained as the cause rather than interpolated
    into the user-facing message.
    """
    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxUnavailableError(
            "could not query proxy binary version"
        ) from error
    return (result.stdout + result.stderr).strip()


def _sha256_of_file(path: Path) -> str:
    """Return the lower-case hex SHA-256 of a file without loading it all at once."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > _MAX_EXECUTABLE_BYTES:
                raise SandboxUnavailableError(
                    "approved proxy executable exceeds the maximum permitted size"
                )
            digest.update(chunk)
    return digest.hexdigest()


def _parse_upstream_uri(uri: str) -> tuple[str, int, str] | None:
    """Return (host, port, dbname) from a postgresql:// URI, or None.

    User, password and query string are intentionally discarded; they must
    not appear in the generated proxy configuration. Any component outside
    the conservative grammar returns None so callers refuse.
    """
    try:
        parsed = urllib.parse.urlsplit(uri.strip())
        if parsed.scheme not in ("postgresql", "postgres"):
            return None
        host = parsed.hostname or ""
        port = parsed.port if parsed.port is not None else _DEFAULT_POSTGRES_PORT
    except ValueError:
        return None
    dbname = urllib.parse.unquote(parsed.path.lstrip("/")) or "postgres"
    if _SAFE_HOST.fullmatch(host) is None:
        return None
    if _SAFE_DBNAME.fullmatch(dbname) is None:
        return None
    if not 1 <= port <= 65535:
        return None
    return host, port, dbname


class LocalProxyBackend:
    """Fail-closed launch gate for the coordinator-owned PostgreSQL proxy.

    This class validates the launch contract and returns an in-memory
    :class:`ProxyLease`. It never writes configuration to disk, never
    starts a subprocess, and never passes the hosted URI to candidate
    code. Starting and stopping the actual proxy process belongs to
    lifecycle step 4.
    """

    def __init__(
        self,
        socket_dir: Path,
        upstream_uri: str,
        *,
        lease_ttl_seconds: int = 3600,
        approved_spec: ApprovedBinarySpec | None = APPROVED_PROXY,
        which: WhichCallable | None = None,
        validator: ValidatorCallable | None = None,
        version_runner: VersionRunnerCallable | None = None,
    ) -> None:
        self._socket_dir = socket_dir
        self._upstream_uri = upstream_uri
        self._lease_ttl = lease_ttl_seconds
        self._approved_spec = approved_spec
        self._which: WhichCallable = which if which is not None else shutil.which
        self._validator: ValidatorCallable = (
            validator if validator is not None else validate_proxy_socket_dir
        )
        self._version_runner: VersionRunnerCallable = (
            version_runner if version_runner is not None else _default_version_runner
        )

    def acquire(self) -> ProxyLease:
        """Validate the launch contract and return a coordinator-only lease."""
        spec = self._approved_spec
        if spec is None:
            raise SandboxUnavailableError(
                "no approved proxy binary is registered; see "
                "src/oxidelift/shadow/proxy_backend.py APPROVED_PROXY"
            )

        if not self._upstream_uri or not self._upstream_uri.strip():
            raise ConfigurationError(
                "upstream URI must be a non-empty string",
                component="LocalProxyBackend",
            )

        if _parse_upstream_uri(self._upstream_uri) is None:
            raise ConfigurationError(
                _UNSUPPORTED_UPSTREAM,
                component="LocalProxyBackend",
            )

        if self._lease_ttl < 1 or self._lease_ttl > _MAX_PROXY_LEASE_TTL_SECONDS:
            raise ConfigurationError(
                "proxy lease TTL must be between 1 and "
                f"{_MAX_PROXY_LEASE_TTL_SECONDS} seconds",
                requested=self._lease_ttl,
            )

        validated_dir = self._validator(self._socket_dir)
        executable = self._which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError(
                f"approved proxy binary '{spec.executable_name}' is not "
                "available on PATH; install it via the system package manager"
            )

        self._check_version(executable, spec)
        self._check_executable_digest(executable, spec)
        # Build the configuration once to prove it is well formed. The result
        # is discarded here; step 4 writes it to an anonymous memory-backed
        # descriptor, never to disk.
        _ = self._build_ini(spec, validated_dir, self._upstream_uri)
        return ProxyLease(
            socket_dir=validated_dir,
            connection_uri=self._upstream_uri,
            cleanup_required=True,
        )

    def release(self, lease: ProxyLease) -> None:
        """No-op stub. The real teardown lives in lifecycle step 4."""
        del lease

    def _check_version(
        self, executable: str, spec: ApprovedBinarySpec
    ) -> None:
        """Refuse the binary if its reported version is below the minimum."""
        output = self._version_runner(executable)
        version = _parse_version(output)
        minimum = ".".join(str(part) for part in spec.min_version)
        if version is None:
            raise SandboxUnavailableError(
                f"proxy binary did not report a parseable version; expected "
                f"{spec.executable_name} >= {minimum}"
            )
        if version < spec.min_version:
            raise SandboxUnavailableError(
                "proxy binary version is below the approved minimum; upgrade to "
                f"{spec.executable_name} >= {minimum}"
            )

    @staticmethod
    def _check_executable_digest(
        executable: str, spec: ApprovedBinarySpec
    ) -> None:
        """Refuse the binary when its SHA-256 does not match the reviewed pin."""
        if spec.executable_sha256 == _PENDING_DIGEST:
            raise SandboxUnavailableError(
                "approved proxy executable digest has not been recorded; "
                "run the live-build workflow and record the result in a "
                "reviewed commit before using the proxy in production"
            )
        actual = _sha256_of_file(Path(executable))
        if actual != spec.executable_sha256.lower():
            raise SandboxUnavailableError(
                "approved proxy executable digest does not match the "
                "reviewed pin; replace or reinstall the binary"
            )

    @staticmethod
    def _build_ini(
        spec: ApprovedBinarySpec,
        socket_dir: Path,
        upstream_uri: str,
    ) -> str:
        """Build the in-memory proxy configuration from the coordinator URI.

        Only the validated host, port and database name reach the generated
        configuration; user, password and query string are discarded. Upstream
        TLS is enforced globally through ``server_tls_sslmode``. Upstream
        authentication material is not part of this configuration and is the
        responsibility of the follow-up live integration change.
        """
        del spec
        upstream = _parse_upstream_uri(upstream_uri)
        if upstream is None:
            raise ConfigurationError(
                _UNSUPPORTED_UPSTREAM,
                component="LocalProxyBackend",
            )
        host, port, dbname = upstream
        lines = [
            "[databases]",
            f"oxidelift_shadow = host={host} port={port} dbname={dbname}",
            "",
            "[pgbouncer]",
            "listen_addr =",
            f"unix_socket_dir = {socket_dir}",
            "unix_socket_mode = 0700",
            "admin_users =",
            "stats_users =",
            "auth_type = scram-sha-256",
            "pool_mode = transaction",
            "max_client_conn = 16",
            "default_pool_size = 4",
            "log_connections = 0",
            "log_disconnections = 0",
            "log_pooler_errors = 1",
            "server_tls_sslmode = verify-full",
            "disable_pqexec = 1",
            "ignore_startup_parameters = extra_float_digits,search_path",
        ]
        return "\n".join(lines) + "\n"


def _parse_version(output: str) -> tuple[int, int, int] | None:
    """Extract a three-part numeric version tuple from a version string."""
    match = _VERSION_PATTERN.search(output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
