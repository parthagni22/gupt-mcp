"""Typed, fail-closed errors.

Every error carries a stable ``code`` that is embedded in ``str(err)`` (e.g.
``[LOW_CONFIDENCE] ...``) so it survives transports that flatten exceptions to
strings. On any error, no redacted text is returned.
"""

from __future__ import annotations

from typing import Any


class GuptError(Exception):
    """Base class for every error raised by the Gupt boundary."""

    code: str = "GUPT_ERROR"

    def __init__(
        self, message: str, *, code: str | None = None, details: dict[str, Any] | None = None
    ) -> None:
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = details or {}
        self.message = message
        super().__init__(f"[{self.code}] {message}")


class DetectionError(GuptError):
    """The engine raised or returned something malformed: unknown risk, so block."""

    code = "DETECTION_ERROR"


class LowConfidenceError(GuptError):
    """A detection scored below its trust threshold and ``on_uncertain`` is ``block``."""

    code = "LOW_CONFIDENCE"


class InputTooLargeError(GuptError):
    code = "INPUT_TOO_LARGE"


class InvalidInputError(GuptError):
    code = "INVALID_INPUT"


class RestoreError(GuptError):
    code = "RESTORE_ERROR"


class SessionNotFoundError(GuptError):
    """Unknown or expired vault session."""

    code = "SESSION_NOT_FOUND"


class AccessDeniedError(GuptError):
    """A file path falls outside the configured allowed directories, or an
    operation is disabled by configuration."""

    code = "ACCESS_DENIED"


class UnknownPolicyError(GuptError):
    code = "UNKNOWN_POLICY"
