from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class OxideLiftError(Exception):
    """A structured, user-safe pipeline error."""

    message: str
    code: str = "OXIDELIFT_ERROR"
    details: dict[str, Any] = field(default_factory=dict)
    exit_code: int = 2

    def __str__(self) -> str:
        return self.message


class ConfigurationError(OxideLiftError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message, "CONFIGURATION_ERROR", details, 2)


class UnsupportedSourceError(OxideLiftError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message, "UNSUPPORTED_SOURCE", details, 3)


class SandboxUnavailableError(OxideLiftError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message, "SANDBOX_UNAVAILABLE", details, 4)


class VerificationError(OxideLiftError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message, "VERIFICATION_FAILED", details, 5)
