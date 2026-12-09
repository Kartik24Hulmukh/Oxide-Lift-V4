"""Refuse to hand credential-bearing database endpoints to candidate processes.

``docs/COW_PROVIDERS.md`` states that the coordinator holds provider
credentials and the candidate holds none. The lifecycle helper in
:mod:`oxidelift.shadow.cow` passes ``CowBranch.endpoint`` into the operation
environment as ``OXIDELIFT_COW_ENDPOINT``. For the local filesystem provider
that value is a directory path and is harmless, but every hosted provider
returns a PostgreSQL URI in the same field. A connector that placed a full
connection URI there would hand the password of a production-adjacent database
to untrusted candidate code.

This module turns that prose rule into a reusable guard with regression tests,
as ``AGENTS.md`` invariant 11 requires for security controls. It performs no
network access, reads no environment variables and holds no provider state.

Only the registered filesystem provider may pass a plain path. Every other
provider name, registered or not, must present a PostgreSQL URL with no user
information, no credential-shaped text, no fragment and no control characters.
Unregistered names cannot reach production because every real connector must
first pass ``ensure_connector_permitted``; they are accepted here only so test
doubles exercise the same strict URL rules.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Final

from oxidelift.errors import ConfigurationError

ENDPOINT_ENV: Final = "OXIDELIFT_COW_ENDPOINT"
MAX_ENDPOINT_LENGTH: Final = 512

_ALLOWED_SCHEMES: Final = frozenset({"postgres", "postgresql"})
_PATH_PROVIDERS: Final = frozenset({"local"})

_CREDENTIAL_SUBSTRING: Final = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential|session|authorization|sslpassword|sslkey)"
)
_CONTROL_OR_SPACE: Final = re.compile(r"[\x00-\x20\x7f]")


def _refuse(message: str, provider: str) -> ConfigurationError:
    """Build a value-free refusal that never echoes the rejected endpoint."""
    return ConfigurationError(f"copy-on-write endpoint rejected: {message}", provider=provider)


def _ensure_path_endpoint_safe(provider: str, endpoint: str) -> str:
    if "://" in endpoint or "@" in endpoint:
        raise _refuse("a filesystem provider endpoint must not be a URL", provider)
    if "?" in endpoint or "#" in endpoint:
        raise _refuse("a filesystem provider endpoint must not carry a query", provider)
    return endpoint


def _ensure_url_endpoint_safe(provider: str, endpoint: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(endpoint)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise _refuse("endpoint is not a parsable URL", provider) from exc
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise _refuse("endpoint scheme is not an approved PostgreSQL scheme", provider)
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise _refuse("endpoint carries user information", provider)
    if not hostname:
        raise _refuse("endpoint has no host", provider)
    if port is not None and not 1 <= port <= 65535:
        raise _refuse("endpoint port is out of range", provider)
    if parsed.fragment:
        raise _refuse("endpoint must not carry a fragment", provider)
    return endpoint


def ensure_endpoint_safe(provider: str, endpoint: str) -> str:
    """Return ``endpoint`` when it is safe for a candidate, or refuse.

    The check is deliberately conservative. It fails closed on anything that
    could carry, or be mistaken for, credential material.
    """
    if not isinstance(provider, str) or not provider:
        raise _refuse("provider name must be a non-empty string", "unknown")
    if not isinstance(endpoint, str) or not endpoint:
        raise _refuse("endpoint must be a non-empty string", provider)
    if len(endpoint) > MAX_ENDPOINT_LENGTH:
        raise _refuse("endpoint exceeds the permitted length", provider)
    if _CONTROL_OR_SPACE.search(endpoint):
        raise _refuse("endpoint contains control characters or whitespace", provider)
    if _CREDENTIAL_SUBSTRING.search(endpoint):
        raise _refuse("endpoint names credential material", provider)
    if provider in _PATH_PROVIDERS:
        return _ensure_path_endpoint_safe(provider, endpoint)
    return _ensure_url_endpoint_safe(provider, endpoint)


def candidate_endpoint_env(provider: str, endpoint: str) -> dict[str, str]:
    """Build the single-variable candidate environment for a CoW branch.

    Callers must use this instead of constructing the mapping by hand, so the
    guard cannot be bypassed by a future connector.
    """
    return {ENDPOINT_ENV: ensure_endpoint_safe(provider, endpoint)}
