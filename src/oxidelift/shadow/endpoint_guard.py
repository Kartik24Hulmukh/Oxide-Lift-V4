"""Refuse credential-bearing database endpoints before candidate execution.

``docs/COW_PROVIDERS.md`` requires that provider credentials stay in the trusted
coordinator. The generic CoW helper exposes ``CowBranch.endpoint`` to the
candidate as ``OXIDELIFT_COW_ENDPOINT``. This module makes that boundary
executable and fail-closed instead of relying on every hosted connector to
remember the rule.

Only the registered local filesystem provider may pass a plain path. Hosted
and unregistered providers must present a credential-free PostgreSQL URL.
Unregistered names cannot reach production because a real connector must first
pass ``ensure_connector_permitted``; applying the strict URL path here also
keeps lifecycle test doubles honest.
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
_INVALID_PERCENT_ESCAPE: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _refuse(message: str, provider: str) -> ConfigurationError:
    """Build a value-free refusal that never echoes the rejected endpoint."""
    return ConfigurationError(f"copy-on-write endpoint rejected: {message}", provider=provider)


def _decoded_for_validation(provider: str, endpoint: str) -> str:
    if _INVALID_PERCENT_ESCAPE.search(endpoint):
        raise _refuse("endpoint contains an invalid percent escape", provider)
    try:
        decoded = urllib.parse.unquote(endpoint, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _refuse("endpoint contains invalid encoded text", provider) from exc
    if decoded != endpoint and "%" in decoded:
        # A second encoded layer is ambiguous to downstream clients. Refuse it
        # instead of trying to predict how many times another library decodes.
        raise _refuse("endpoint contains nested percent encoding", provider)
    return decoded


def _ensure_common_safe(provider: str, endpoint: str) -> str:
    if len(endpoint) > MAX_ENDPOINT_LENGTH:
        raise _refuse("endpoint exceeds the permitted length", provider)
    decoded = _decoded_for_validation(provider, endpoint)
    if _CONTROL_OR_SPACE.search(decoded):
        raise _refuse("endpoint contains control characters or whitespace", provider)
    if _CREDENTIAL_SUBSTRING.search(decoded):
        raise _refuse("endpoint names credential material", provider)
    return decoded


def _ensure_path_endpoint_safe(provider: str, endpoint: str, decoded: str) -> str:
    if "://" in decoded or "@" in decoded:
        raise _refuse("a filesystem provider endpoint must not be a URL", provider)
    if "?" in decoded or "#" in decoded:
        raise _refuse("a filesystem provider endpoint must not carry a query", provider)
    return endpoint


def _ensure_url_endpoint_safe(provider: str, endpoint: str, decoded: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(decoded)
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


def ensure_endpoint_safe(provider: object, endpoint: object) -> str:
    """Return a candidate-safe string endpoint, otherwise fail closed.

    ``provider`` and ``endpoint`` cross a connector boundary, so the public
    function accepts untrusted objects and narrows them before calling typed
    helpers. Validation inspects both the literal URL and its single
    percent-decoded representation. The original string is returned so accepted
    query options keep their exact spelling, but encoded credentials cannot hide
    from checks.
    """
    if not isinstance(provider, str) or not provider:
        raise _refuse("provider name must be a non-empty string", "unknown")
    if not isinstance(endpoint, str) or not endpoint:
        raise _refuse("endpoint must be a non-empty string", provider)
    decoded = _ensure_common_safe(provider, endpoint)
    if provider in _PATH_PROVIDERS:
        return _ensure_path_endpoint_safe(provider, endpoint, decoded)
    return _ensure_url_endpoint_safe(provider, endpoint, decoded)


def candidate_endpoint_env(provider: object, endpoint: object) -> dict[str, str]:
    """Build the only candidate variable permitted for a CoW endpoint."""
    return {ENDPOINT_ENV: ensure_endpoint_safe(provider, endpoint)}
