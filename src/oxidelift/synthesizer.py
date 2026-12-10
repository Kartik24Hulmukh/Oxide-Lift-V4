"""Provider-neutral counterexample-guided synthesis for generated Rust.

The deterministic translator in :mod:`oxidelift.compiler` is the default path and
the only one that runs with no external dependency and no cost. This module adds
an **opt-in** repair loop for the cases that translator refuses: when a candidate
fails to compile or fails differential verification, a bounded synthesis attempt
may propose a replacement, which is then re-checked by exactly the same gates.

Nothing here weakens a gate. A synthesized candidate that does not compile, or
that does not reach full observed parity, is discarded in the same way a
handwritten one would be.

Security properties enforced by construction
--------------------------------------------
* **No network client is defined in this module.** Callers inject a
  :class:`Transport`. A test therefore cannot reach a provider by accident,
  because there is no code path that would open a socket.
* **The API key is never stored.** It is read from the environment at call time,
  passed as a parameter, and never assigned to a field. No dataclass, ``repr``,
  log record or serialised artifact in this package can contain it.
* **Exceptions are scrubbed.** Any message leaving this module has the key value
  removed, so a provider error that echoes a header cannot leak it onward.
* **Prompts are value-free.** Only folded diagnostics from
  :mod:`oxidelift.diagnostic_folder` and a declared signature are sent. Raw
  source, request payloads and counterexample values never leave the host.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from oxidelift.diagnostic_folder import FoldedDiagnostic, fold_digest, summarize_for_prompt
from oxidelift.errors import ConfigurationError, UnsupportedSourceError

PROVIDER_VARIABLE = "OXIDELIFT_LLM_PROVIDER"
"""Environment variable naming the provider. Unset means synthesis is disabled."""

KEY_VARIABLE = "OXIDELIFT_LLM_API_KEY"  # noqa: S105 - variable name, not a credential
"""Environment variable holding the provider credential. Never persisted."""

BASE_URL_VARIABLE = "OXIDELIFT_LLM_BASE_URL"
"""Required only for ``openai-compatible``; ignored for first-party providers."""

MODEL_VARIABLE = "OXIDELIFT_LLM_MODEL"
"""Optional explicit model identifier. Falls back to the provider default."""

SUPPORTED_PROVIDERS = ("anthropic", "openai", "gemini", "openai-compatible")

MAX_RESPONSE_BYTES = 256 * 1024
"""Largest provider response accepted. Anything larger is refused unparsed."""

MAX_CANDIDATE_BYTES = 64 * 1024
"""Largest candidate Rust body accepted from a provider."""

MAX_ATTEMPTS = 4
"""Hard ceiling on synthesis attempts for one target, regardless of caller input."""

_DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-4-5",
    "openai": "gpt-4.1",
    "gemini": "gemini-2.5-pro",
    "openai-compatible": "default",
}

_FENCED_RUST = re.compile(r"```(?:rust|rs)?\s*\n(?P<body>.*?)```", re.DOTALL)

# Constructs a synthesized candidate may never contain. These are checked before
# the candidate reaches the compiler, so a refusal costs nothing.
_FORBIDDEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bunsafe\b"), "unsafe Rust"),
    (re.compile(r"\binclude_str!|\binclude_bytes!|\binclude!"), "file inclusion macro"),
    (re.compile(r"\bstd::process\b|\bCommand::new\b"), "process execution"),
    (re.compile(r"\bstd::net\b|\bTcpStream\b|\bUdpSocket\b"), "network access"),
    (re.compile(r"\bstd::fs\b|\bFile::(?:open|create)\b"), "filesystem access"),
    (re.compile(r"\bstd::env\b"), "environment access"),
    (re.compile(r"#!\[.*no_std.*\]"), "crate-level attribute change"),
    (re.compile(r"\bextern\s+\"C\"\b"), "foreign function interface"),
    (re.compile(r"\basm!|\bglobal_asm!"), "inline assembly"),
)

_ASCII_PRINTABLE = re.compile(r"^[\x09\x0a\x0d\x20-\x7e]*$")


@dataclass(frozen=True, slots=True)
class ProviderRequest:
    """One transport-ready request.

    The credential is deliberately absent. ``auth_header`` names the header the
    transport must populate; the transport receives the value separately so that
    this object stays safe to log, hash or serialise.
    """

    provider: str
    url: str
    model: str
    headers: dict[str, str]
    auth_header: str
    body: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "url": self.url,
            "model": self.model,
            "auth_header": self.auth_header,
        }


@runtime_checkable
class Transport(Protocol):
    """Sends a :class:`ProviderRequest` and returns the raw response body.

    Implementations are supplied by the caller. This package ships none, so no
    import of :mod:`oxidelift.synthesizer` can by itself perform network I/O.
    """

    def send(self, request: ProviderRequest, api_key: str) -> str:
        """Return the raw response body as text, or raise on transport failure."""
        ...


@dataclass(frozen=True, slots=True)
class SynthesisRequest:
    """What the loop knows about the target it is trying to repair."""

    runtime: str
    symbol: str
    signature: str
    diagnostics: tuple[FoldedDiagnostic, ...] = ()
    previous_attempts: int = 0


@dataclass(frozen=True, slots=True)
class SynthesisResult:
    """A refusal, or a candidate that passed every static check in this module."""

    accepted: bool
    reason_code: str
    message: str
    candidate: str | None = None
    provider: str | None = None
    model: str | None = None
    attempts: int = 0
    diagnostic_digests: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "reason_code": self.reason_code,
            "message": self.message,
            "provider": self.provider,
            "model": self.model,
            "attempts": self.attempts,
            "diagnostic_digests": list(self.diagnostic_digests),
            "candidate_present": self.candidate is not None,
        }


def _scrub(message: str, secret: str | None) -> str:
    """Remove any occurrence of ``secret`` from ``message``.

    Called on every message leaving this module. A provider that echoes an
    ``Authorization`` header into its error body therefore cannot leak it.
    """
    if not secret:
        return message
    return message.replace(secret, "<redacted>")


def synthesis_enabled(environment: dict[str, str] | None = None) -> bool:
    """Return ``True`` only when a provider is explicitly selected."""
    source = os.environ if environment is None else environment
    return bool(source.get(PROVIDER_VARIABLE, "").strip())


def resolve_provider(environment: dict[str, str] | None = None) -> str:
    """Return the configured provider name, or raise :class:`ConfigurationError`."""
    source = os.environ if environment is None else environment
    provider = source.get(PROVIDER_VARIABLE, "").strip().lower()
    if not provider:
        raise ConfigurationError(
            f"{PROVIDER_VARIABLE} is not set; deterministic compilation is the default path"
        )
    if provider not in SUPPORTED_PROVIDERS:
        supported = ", ".join(SUPPORTED_PROVIDERS)
        raise ConfigurationError(f"unsupported provider; supported providers are {supported}")
    return provider


def resolve_api_key(environment: dict[str, str] | None = None) -> str:
    """Return the configured credential without recording it anywhere.

    The value is returned to the immediate caller and must not be stored. The
    error raised when it is missing never contains a partial value.
    """
    source = os.environ if environment is None else environment
    api_key = source.get(KEY_VARIABLE, "").strip()
    if not api_key:
        raise ConfigurationError(f"{KEY_VARIABLE} is not set")
    return api_key


def resolve_model(provider: str, environment: dict[str, str] | None = None) -> str:
    source = os.environ if environment is None else environment
    configured = source.get(MODEL_VARIABLE, "").strip()
    if configured:
        return configured
    return _DEFAULT_MODELS[provider]


def _base_url(provider: str, environment: dict[str, str] | None) -> str:
    source = os.environ if environment is None else environment
    if provider == "openai-compatible":
        configured = source.get(BASE_URL_VARIABLE, "").strip()
        if not configured:
            raise ConfigurationError(
                f"{BASE_URL_VARIABLE} is required when the provider is openai-compatible"
            )
        if not configured.startswith("https://"):
            raise ConfigurationError(f"{BASE_URL_VARIABLE} must use https")
        return configured.rstrip("/")
    return {
        "anthropic": "https://api.anthropic.com",
        "openai": "https://api.openai.com",
        "gemini": "https://generativelanguage.googleapis.com",
    }[provider]


def build_prompt(request: SynthesisRequest) -> str:
    """Return the bounded, value-free instruction text sent to a provider.

    Only a declared signature and folded diagnostics appear. No source file, no
    payload, no counterexample value and no path is included.
    """
    diagnostics = summarize_for_prompt(request.diagnostics)
    return (
        "Repair a single safe Rust function so it compiles and matches a "
        "reference implementation exactly.\n\n"
        f"Source runtime: {request.runtime}\n"
        f"Function name: {request.symbol}\n"
        f"Required signature: {request.signature}\n\n"
        "Observed failures, redacted:\n"
        f"{diagnostics}\n\n"
        "Rules:\n"
        "- Return exactly one fenced rust code block and nothing else.\n"
        "- The block must contain only the function body and any pure helpers.\n"
        "- No unsafe, no I/O, no process, network, filesystem or environment access.\n"
        "- No external crates beyond those already declared.\n"
        "- Preserve the signature exactly.\n"
    )


def build_request(
    request: SynthesisRequest,
    *,
    provider: str,
    model: str,
    environment: dict[str, str] | None = None,
) -> ProviderRequest:
    """Return a transport-ready request carrying no credential."""
    prompt = build_prompt(request)
    base = _base_url(provider, environment)
    common = {"content-type": "application/json"}

    if provider == "anthropic":
        return ProviderRequest(
            provider=provider,
            url=f"{base}/v1/messages",
            model=model,
            headers={**common, "anthropic-version": "2023-06-01"},
            auth_header="x-api-key",
            body={
                "model": model,
                "max_tokens": 4096,
                "temperature": 0,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
    if provider == "gemini":
        return ProviderRequest(
            provider=provider,
            url=f"{base}/v1beta/models/{model}:generateContent",
            model=model,
            headers=dict(common),
            auth_header="x-goog-api-key",
            body={
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0, "maxOutputTokens": 4096},
            },
        )
    return ProviderRequest(
        provider=provider,
        url=f"{base}/v1/chat/completions",
        model=model,
        headers=dict(common),
        auth_header="authorization",
        body={
            "model": model,
            "temperature": 0,
            "max_tokens": 4096,
            "messages": [{"role": "user", "content": prompt}],
        },
    )


def _text_from_anthropic(payload: dict[str, object]) -> str:
    content = payload.get("content")
    if not isinstance(content, list):
        raise UnsupportedSourceError("provider response has no content block")
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            text = item.get("text")
            if isinstance(text, str):
                parts.append(text)
    if not parts:
        raise UnsupportedSourceError("provider response contained no text block")
    return "".join(parts)


def _text_from_openai(payload: dict[str, object]) -> str:
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise UnsupportedSourceError("provider response has no choices")
    first = choices[0]
    if not isinstance(first, dict):
        raise UnsupportedSourceError("provider response choice is malformed")
    message = first.get("message")
    if not isinstance(message, dict):
        raise UnsupportedSourceError("provider response choice has no message")
    content = message.get("content")
    if not isinstance(content, str) or not content:
        raise UnsupportedSourceError("provider response message has no text content")
    return content


def _text_from_gemini(payload: dict[str, object]) -> str:
    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise UnsupportedSourceError("provider response has no candidates")
    first = candidates[0]
    if not isinstance(first, dict):
        raise UnsupportedSourceError("provider response candidate is malformed")
    content = first.get("content")
    if not isinstance(content, dict):
        raise UnsupportedSourceError("provider response candidate has no content")
    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise UnsupportedSourceError("provider response candidate has no parts")
    texts = [item["text"] for item in parts if isinstance(item, dict) and "text" in item]
    joined = "".join(text for text in texts if isinstance(text, str))
    if not joined:
        raise UnsupportedSourceError("provider response candidate has no text part")
    return joined


def extract_text(provider: str, raw: str) -> str:
    """Parse a bounded provider response and return its assistant text.

    Raises :class:`UnsupportedSourceError` for oversized, non-JSON or
    structurally unexpected responses. The raw body is never echoed.
    """
    if len(raw.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise UnsupportedSourceError(
            f"provider response exceeds {MAX_RESPONSE_BYTES} bytes and was not parsed"
        )
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UnsupportedSourceError("provider response was not valid JSON") from exc
    if not isinstance(payload, dict):
        raise UnsupportedSourceError("provider response was not a JSON object")
    if provider == "anthropic":
        return _text_from_anthropic(payload)
    if provider == "gemini":
        return _text_from_gemini(payload)
    return _text_from_openai(payload)


def extract_candidate(text: str) -> str:
    """Return the single fenced Rust block in ``text``.

    Refuses when there is no block, more than one block, the block is empty,
    oversized, or contains non-printable characters.
    """
    blocks = _FENCED_RUST.findall(text)
    if not blocks:
        raise UnsupportedSourceError("provider response contained no fenced rust block")
    if len(blocks) > 1:
        raise UnsupportedSourceError("provider response contained more than one code block")
    candidate = str(blocks[0]).strip()
    if not candidate:
        raise UnsupportedSourceError("provider response contained an empty code block")
    encoded = candidate.encode("utf-8")
    if len(encoded) > MAX_CANDIDATE_BYTES:
        raise UnsupportedSourceError(
            f"candidate exceeds {MAX_CANDIDATE_BYTES} bytes and was refused"
        )
    if _ASCII_PRINTABLE.match(candidate) is None:
        raise UnsupportedSourceError("candidate contained non-printable characters")
    return candidate


def check_candidate(candidate: str) -> None:
    """Refuse a candidate containing any construct outside the Phase 1 boundary.

    This runs before the candidate reaches ``cargo``, so a refusal is free. It
    never replaces the compiler check; it only makes an obviously unacceptable
    candidate fail fast with a precise reason.
    """
    for pattern, description in _FORBIDDEN_PATTERNS:
        if pattern.search(candidate):
            raise UnsupportedSourceError(f"candidate contains {description}")
    if "fn " not in candidate:
        raise UnsupportedSourceError("candidate declares no function")


def synthesize(
    request: SynthesisRequest,
    transport: Transport,
    *,
    environment: dict[str, str] | None = None,
    max_attempts: int = 1,
) -> SynthesisResult:
    """Run one bounded synthesis attempt against an injected transport.

    Returns a :class:`SynthesisResult` rather than raising for an expected
    refusal, so a caller can record the outcome without exception handling.
    Configuration problems still raise, because they indicate operator error.

    ``max_attempts`` is clamped to :data:`MAX_ATTEMPTS`. The loop stops early
    when the diagnostic digest stops changing, because an unchanged digest means
    the previous attempt produced an identical failure and further spending
    cannot help.
    """
    provider = resolve_provider(environment)
    api_key = resolve_api_key(environment)
    model = resolve_model(provider, environment)
    attempts = max(1, min(int(max_attempts), MAX_ATTEMPTS))

    seen_digests: list[str] = []
    current = request
    last_message = "no attempt was made"
    last_code = "synthesis-not-attempted"

    for attempt in range(1, attempts + 1):
        digest = fold_digest(current.diagnostics)
        if digest in seen_digests:
            return SynthesisResult(
                accepted=False,
                reason_code="synthesis-not-converging",
                message="diagnostics did not change between attempts",
                provider=provider,
                model=model,
                attempts=attempt - 1,
                diagnostic_digests=tuple(seen_digests),
            )
        seen_digests.append(digest)

        provider_request = build_request(
            current, provider=provider, model=model, environment=environment
        )
        try:
            raw = transport.send(provider_request, api_key)
            text = extract_text(provider, raw)
            candidate = extract_candidate(text)
            check_candidate(candidate)
        except UnsupportedSourceError as exc:
            last_code = "synthesis-refused"
            last_message = _scrub(str(exc), api_key)
            continue
        except (OSError, ValueError) as exc:
            last_code = "synthesis-transport-failed"
            last_message = _scrub(str(exc), api_key)
            continue

        return SynthesisResult(
            accepted=True,
            reason_code="synthesis-candidate-produced",
            message="candidate passed static synthesis checks and awaits verification",
            candidate=candidate,
            provider=provider,
            model=model,
            attempts=attempt,
            diagnostic_digests=tuple(seen_digests),
        )

    return SynthesisResult(
        accepted=False,
        reason_code=last_code,
        message=last_message,
        provider=provider,
        model=model,
        attempts=attempts,
        diagnostic_digests=tuple(seen_digests),
    )


def describe_configuration(environment: dict[str, str] | None = None) -> dict[str, Any]:
    """Return a credential-free description of the current synthesis settings.

    Safe to print, log or embed in evidence: it reports only whether a key is
    present, never any part of its value.
    """
    source = os.environ if environment is None else environment
    provider = source.get(PROVIDER_VARIABLE, "").strip().lower()
    configured = provider in SUPPORTED_PROVIDERS
    return {
        "enabled": bool(provider),
        "provider": provider or None,
        "provider_supported": configured,
        "model": _DEFAULT_MODELS.get(provider) if configured else None,
        "api_key_present": bool(source.get(KEY_VARIABLE, "").strip()),
        "max_attempts": MAX_ATTEMPTS,
    }


def supported_providers() -> Sequence[str]:
    return SUPPORTED_PROVIDERS
