"""Typed errors raised by the agent-swarm client."""

from __future__ import annotations

from typing import Any, Mapping, Optional

__all__ = ["SwarmError", "SwarmApiError", "SwarmStreamError"]

#: Error codes the server may emit (non-exhaustive; unknown codes pass through).
KNOWN_CODES = frozenset(
    {
        "TASK_NOT_FOUND",
        "SESSION_NOT_FOUND",
        "STALE_FENCE",
        "SESSION_BUSY",
        "NO_CAPACITY",
        "QUEUE_FULL",
        "RESOURCE_EXHAUSTED",
        "BUDGET_EXCEEDED",
        "TIER_POLICY_VIOLATION",
        "HARNESS_ERROR",
        "PROTOCOL_ERROR",
        "SANDBOX_ERROR",
        "EGRESS_BLOCKED",
        "UNSUPPORTED",
        "INVALID_REQUEST",
        "UNAUTHORIZED",
        "CANCELLED",
        "TIMEOUT",
        "IO_ERROR",
        "SERDE_ERROR",
        "NOT_FOUND",
    }
)

_RETRYABLE = frozenset(
    {"RESOURCE_EXHAUSTED", "NO_CAPACITY", "QUEUE_FULL", "SESSION_BUSY", "HARNESS_ERROR", "TIMEOUT"}
)


class SwarmError(Exception):
    """Base class for all agent-swarm client errors."""


class SwarmApiError(SwarmError):
    """A non-2xx response from ``agent-swarmd``.

    Attributes:
        code: Stable machine-readable code, e.g. ``SESSION_NOT_FOUND``.
            ``HTTP_<status>`` when the body carried no error envelope.
        message: Human-readable message from the server.
        status: HTTP status code.
    """

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(f"{code} ({status}): {message}")
        self.code = code
        self.message = message
        self.status = status

    @property
    def retryable(self) -> bool:
        """Whether retrying (possibly elsewhere / later) may succeed."""
        return self.code in _RETRYABLE

    @classmethod
    def from_body(cls, status: int, body: Optional[Any], fallback_text: str = "") -> "SwarmApiError":
        """Build from a decoded ``{"error": {"code", "message"}}`` envelope."""
        if isinstance(body, Mapping):
            err = body.get("error")
            if isinstance(err, Mapping):
                code = str(err.get("code") or f"HTTP_{status}")
                message = str(err.get("message") or fallback_text or "").strip()[:512]
                return cls(code, message, status)
        return cls(f"HTTP_{status}", fallback_text.strip()[:512], status)

    def __repr__(self) -> str:
        return f"SwarmApiError(code={self.code!r}, message={self.message!r}, status={self.status})"


class SwarmStreamError(SwarmError):
    """The event stream ended or failed before the terminal ``finished`` event."""

    def __init__(self, message: str, last_seq: int) -> None:
        super().__init__(f"{message} (last_seq={last_seq})")
        self.last_seq = last_seq
