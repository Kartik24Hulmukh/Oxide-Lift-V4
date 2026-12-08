"""Optional Neon PostgreSQL copy-on-write branch provider."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from oxidelift.errors import ConfigurationError, OxideLiftError
from oxidelift.shadow.cow import CowBranch

_MAX_RESPONSE_BYTES = 1_048_576
_DEFAULT_TIMEOUT_SECONDS = 10.0
_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
_BRANCH_ID_PATTERN = re.compile(r"^br-[A-Za-z0-9_-]+$")
_ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HOST_PATTERN = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_BRANCH_PREFIX = "oxidelift-"

Transport = Callable[[urllib.request.Request, float], bytes]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class NeonCowProvider:
    """Create Neon branches while keeping returned connection credentials coordinator-local."""

    def __init__(
        self,
        *,
        api_base_url: str,
        project_id: str,
        parent_branch_id: str,
        database: str,
        role: str,
        allowed_endpoint_hosts: tuple[str, ...] = (),
        allowed_endpoint_suffixes: tuple[str, ...] = (),
        credential_env_var: str,
        min_ttl_seconds: int = 30,
        max_ttl_seconds: int = 3600,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = _MAX_RESPONSE_BYTES,
        transport: Transport | None = None,
    ) -> None:
        self._api_base_url = self._validate_api_base_url(api_base_url)
        if not _ID_PATTERN.fullmatch(project_id) or not _BRANCH_ID_PATTERN.fullmatch(
            parent_branch_id
        ):
            raise ConfigurationError("Neon project and parent branch IDs are invalid")
        if not database or not role or "\x00" in database or "\x00" in role:
            raise ConfigurationError("Neon database and role must be non-empty")
        if not _ENV_NAME_PATTERN.fullmatch(credential_env_var):
            raise ConfigurationError("credential_env_var must be an environment variable name")
        if not 30 <= min_ttl_seconds <= max_ttl_seconds <= 3600:
            raise ConfigurationError("Neon TTL bounds must be within 30 and 3600 seconds")
        if not 0 < timeout_seconds <= 60:
            raise ConfigurationError("Neon request timeout must be between 0 and 60 seconds")
        if not 1 <= max_response_bytes <= _MAX_RESPONSE_BYTES:
            raise ConfigurationError("Neon response limit must be between 1 byte and 1 MiB")
        hosts = self._normalize_hosts(allowed_endpoint_hosts)
        suffixes = self._normalize_hosts(allowed_endpoint_suffixes)
        if not hosts and not suffixes:
            raise ConfigurationError("at least one Neon endpoint host allowlist entry is required")

        self._project_id = project_id
        self._parent_branch_id = parent_branch_id
        self._database = database
        self._role = role
        self._allowed_endpoint_hosts = frozenset(hosts)
        self._allowed_endpoint_suffixes = tuple(suffixes)
        self._credential_env_var = credential_env_var
        self._min_ttl_seconds = min_ttl_seconds
        self._max_ttl_seconds = max_ttl_seconds
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._transport = transport or self._urllib_transport
        self._connection_uris: dict[str, tuple[str, str]] = {}
        self._owned_branch_ids: set[str] = set()

    @property
    def name(self) -> str:
        return "neon"

    def create_branch(self, source: str, ttl_seconds: int) -> CowBranch:
        self._validate_api_host()
        if source != self._parent_branch_id:
            raise OxideLiftError(
                "Neon source must match the configured parent branch",
                "NEON_SOURCE_MISMATCH",
            )
        if not self._min_ttl_seconds <= ttl_seconds <= self._max_ttl_seconds:
            raise OxideLiftError("Neon branch TTL is outside configured bounds", "NEON_TTL_INVALID")

        branch_name = f"{_BRANCH_PREFIX}{uuid.uuid4().hex}"
        expires_at = (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
        payload = {
            "branch": {
                "name": branch_name,
                "parent_id": self._parent_branch_id,
                "expires_at": expires_at,
            },
            "endpoints": [{"type": "read_write"}],
        }
        created_branch_id: str | None = None
        try:
            response = self._json_request(
                "POST",
                self._project_path("branches"),
                payload=payload,
            )
            branch = self._object(response, "branch")
            branch_id = branch.get("id")
            if not isinstance(branch_id, str) or not _BRANCH_ID_PATTERN.fullmatch(branch_id):
                raise self._invalid_response()
            created_branch_id = branch_id
            if branch.get("name") != branch_name:
                raise OxideLiftError(
                    "Neon returned a branch with an unexpected name",
                    "NEON_BRANCH_INVALID",
                )
            self._owned_branch_ids.add(branch_id)
            if branch.get("parent_id") != self._parent_branch_id:
                raise OxideLiftError(
                    "Neon returned a branch with an unexpected parent",
                    "NEON_BRANCH_INVALID",
                )
            uri_response = self._json_request(
                "GET",
                f"{self._project_path('connection_uri')}?"
                + urllib.parse.urlencode(
                    {
                        "branch_id": branch_id,
                        "database_name": self._database,
                        "role_name": self._role,
                    }
                ),
            )
            uri = uri_response.get("uri")
            if not isinstance(uri, str):
                raise self._invalid_response()
            endpoint = self._redact_connection_uri(uri)
            self._connection_uris[branch_id] = (uri, endpoint)
            return CowBranch(self.name, branch_id, endpoint)
        except OxideLiftError:
            if created_branch_id is not None and created_branch_id in self._owned_branch_ids:
                try:
                    self._delete_branch_id(created_branch_id)
                except OxideLiftError:
                    self._connection_uris.pop(created_branch_id, None)
                    raise OxideLiftError(
                        "Neon branch setup failed and cleanup could not be confirmed",
                        "NEON_CLEANUP_FAILED",
                        {"branch_id": created_branch_id},
                        5,
                    ) from None
            raise

    def connection_uri(self, branch: CowBranch) -> str:
        """Return connection credentials to trusted coordinator code only."""
        self._validate_branch(branch)
        self._validate_endpoint(branch.endpoint)
        material = self._connection_uris.get(branch.branch_id)
        if material is None or material[1] != branch.endpoint:
            raise OxideLiftError(
                "Neon branch has no coordinator connection handle",
                "NEON_BRANCH_INVALID",
            )
        self._validate_connection_uri(material[0])
        return material[0]

    def destroy_branch(self, branch: CowBranch) -> None:
        self._validate_branch(branch)
        self._validate_endpoint(branch.endpoint)
        self._delete_branch_id(branch.branch_id)
        self._connection_uris.pop(branch.branch_id, None)

    def _delete_branch_id(self, branch_id: str) -> None:
        self._validate_api_host()
        if not _BRANCH_ID_PATTERN.fullmatch(branch_id) or branch_id == self._parent_branch_id:
            raise OxideLiftError("Neon branch ID is invalid for deletion", "NEON_BRANCH_INVALID")
        if branch_id not in self._owned_branch_ids:
            raise OxideLiftError("Neon branch is not owned by this provider", "NEON_BRANCH_INVALID")
        with suppress(_NotFound):
            self._json_request("DELETE", self._project_path(f"branches/{branch_id}"))

    def _validate_branch(self, branch: CowBranch) -> None:
        self._validate_api_host()
        if (
            branch.provider != self.name
            or not _BRANCH_ID_PATTERN.fullmatch(branch.branch_id)
            or branch.branch_id == self._parent_branch_id
            or branch.branch_id not in self._owned_branch_ids
        ):
            raise OxideLiftError(
                "Neon branch does not belong to this provider",
                "NEON_BRANCH_INVALID",
            )

    def _project_path(self, resource: str) -> str:
        self._validate_api_host()
        return f"/projects/{self._project_id}/{resource}"

    def _json_request(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = os.environ.get(self._credential_env_var)
        if not token:
            raise OxideLiftError(
                "Neon API credential environment variable is not set",
                "NEON_CREDENTIAL_MISSING",
            )
        self._validate_api_host()
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        # URL is derived only from the constructor-validated HTTPS API base and fixed paths.
        request = urllib.request.Request(  # noqa: S310
            f"{self._api_base_url}{path}",
            data=body,
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            response = self._transport(request, self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                if method == "DELETE":
                    raise _NotFound from None
                raise OxideLiftError("Neon API request failed", "NEON_REQUEST_FAILED") from None
            raise OxideLiftError("Neon API request failed", "NEON_REQUEST_FAILED") from None
        except Exception:
            raise OxideLiftError("Neon API request failed", "NEON_REQUEST_FAILED") from None
        if not isinstance(response, bytes) or len(response) > self._max_response_bytes:
            raise self._invalid_response()
        if method == "DELETE" and not response:
            return {}
        try:
            parsed = json.loads(response)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise self._invalid_response() from None
        if not isinstance(parsed, dict):
            raise self._invalid_response()
        return parsed

    def _redact_connection_uri(self, uri: str) -> str:
        parsed = self._validate_connection_uri(uri)
        hostname = parsed.hostname
        if hostname is None:
            raise self._invalid_response()
        host = hostname.lower()
        if parsed.port is not None:
            host = f"{host}:{parsed.port}"
        database = urllib.parse.quote(self._database, safe="")
        return f"postgresql://{host}/{database}?sslmode=require"

    def _validate_connection_uri(self, uri: str) -> urllib.parse.SplitResult:
        try:
            parsed = urllib.parse.urlsplit(uri)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            raise self._invalid_response() from None
        if (
            parsed.scheme not in {"postgres", "postgresql", "postgresql+ssl"}
            or not hostname
            or not parsed.username
            or not parsed.password
            or not parsed.path
            or bool(parsed.fragment)
        ):
            raise self._invalid_response()
        self._validate_endpoint_host(hostname)
        if (
            urllib.parse.unquote(parsed.username) != self._role
            or urllib.parse.unquote(parsed.path[1:]) != self._database
        ):
            raise self._invalid_response()
        if port is not None and not 1 <= port <= 65535:
            raise self._invalid_response()
        return parsed

    def _validate_endpoint(self, endpoint: str) -> None:
        try:
            parsed = urllib.parse.urlsplit(endpoint)
            hostname = parsed.hostname
        except ValueError:
            raise OxideLiftError("Neon endpoint is invalid", "NEON_ENDPOINT_INVALID") from None
        if parsed.scheme != "postgresql" or not hostname or parsed.username or parsed.password:
            raise OxideLiftError("Neon endpoint is invalid", "NEON_ENDPOINT_INVALID")
        self._validate_endpoint_host(hostname)

    def _validate_endpoint_host(self, hostname: str) -> None:
        normalized = hostname.rstrip(".").lower()
        if normalized in self._allowed_endpoint_hosts:
            return
        if any(
            normalized == suffix or normalized.endswith(f".{suffix}")
            for suffix in self._allowed_endpoint_suffixes
        ):
            return
        raise OxideLiftError(
            "Neon endpoint host is not in the configured allowlist",
            "NEON_ENDPOINT_NOT_ALLOWED",
        )

    @staticmethod
    def _normalize_hosts(hosts: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for host in hosts:
            candidate = host.rstrip(".").lower()
            if (
                not candidate
                or _HOST_PATTERN.fullmatch(candidate) is None
                or "://" in candidate
                or "/" in candidate
                or ":" in candidate
                or "@" in candidate
                or candidate.startswith(".")
                or ".." in candidate
            ):
                raise ConfigurationError("Neon endpoint allowlist entries must be hostnames")
            normalized.append(candidate)
        return tuple(normalized)

    @staticmethod
    def _validate_api_base_url(api_base_url: str) -> str:
        try:
            parsed = urllib.parse.urlsplit(api_base_url)
            _ = parsed.port
        except ValueError:
            raise ConfigurationError("Neon API base URL is invalid") from None
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or _HOST_PATTERN.fullmatch(parsed.hostname.lower()) is None
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ConfigurationError("Neon API base URL must be an explicit HTTPS URL")
        return api_base_url.rstrip("/")

    def _validate_api_host(self) -> None:
        self._validate_api_base_url(self._api_base_url)

    def _object(self, value: Mapping[str, Any], key: str) -> dict[str, Any]:
        nested = value.get(key)
        if not isinstance(nested, dict):
            raise self._invalid_response()
        return nested

    @staticmethod
    def _invalid_response() -> OxideLiftError:
        return OxideLiftError("Neon API returned an invalid response", "NEON_RESPONSE_INVALID")

    def _urllib_transport(self, request: urllib.request.Request, timeout: float) -> bytes:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            data = response.read(self._max_response_bytes + 1)
        return cast(bytes, data)


class _NotFound(Exception):
    """Internal, value-free marker for idempotent branch deletion."""
