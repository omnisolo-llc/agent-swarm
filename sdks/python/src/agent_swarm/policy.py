"""Builders for :data:`~agent_swarm.types.SessionPolicy` and task requests.

Each builder returns the exact snake_case JSON shape the server expects::

    >>> reuse("ses_1", on_missing="import_capsule_to_fresh")
    {'mode': 'reuse_session', 'session_id': 'ses_1', 'on_missing': 'import_capsule_to_fresh'}
    >>> fresh_session()
    {'mode': 'fresh_session', 'reuse_warm_sandbox': True, 'workspace_mode': 'clean_scratch'}
    >>> fresh_sandbox("container")
    {'mode': 'fresh_sandbox', 'min_tier': 'container', 'teardown_on_complete': True}
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Mapping, Optional

from .types import (
    HARNESS_KINDS,
    ISOLATION_MODES,
    ON_MISSING,
    PAYER_MODES,
    SANDBOX_TIERS,
    WORKSPACE_MODES,
    FreshSandboxPolicy,
    FreshSessionPolicy,
    ReuseSessionPolicy,
    SessionPolicy,
    TaskRequest,
)

__all__ = [
    "reuse",
    "fresh_session",
    "fresh_sandbox",
    "custom_harness",
    "validate_harness",
    "task_request",
]


def _check(value: str, allowed: Iterable[str], what: str) -> str:
    allowed = tuple(allowed)
    if value not in allowed:
        raise ValueError(f"invalid {what} {value!r}; expected one of {', '.join(allowed)}")
    return value


def reuse(
    session_id: str,
    *,
    expected_fence: Optional[int] = None,
    on_missing: str = "fail",
) -> ReuseSessionPolicy:
    """Route to the exact same live session, preserving its context.

    Args:
        session_id: ``TaskResult.session_id`` from a previous turn.
        expected_fence: ``TaskResult.fence`` from the previous turn; the server
            rejects a stale fence with ``STALE_FENCE`` (split-brain guard).
        on_missing: ``fail`` (default, ``SESSION_NOT_FOUND``),
            ``import_capsule_to_fresh`` (seamless recovery from the last
            exported capsule) or ``start_fresh``.
    """
    if not session_id:
        raise ValueError("session_id must not be empty")
    policy: Dict[str, Any] = {
        "mode": "reuse_session",
        "session_id": session_id,
        "on_missing": _check(on_missing, ON_MISSING, "on_missing"),
    }
    if expected_fence is not None:
        if expected_fence < 0:
            raise ValueError("expected_fence must be >= 0")
        policy["expected_fence"] = int(expected_fence)
    return policy  # type: ignore[return-value]


def fresh_session(
    *,
    reuse_warm_sandbox: bool = True,
    workspace_mode: str = "clean_scratch",
) -> FreshSessionPolicy:
    """Start a new agent session with zero context bleed.

    Args:
        reuse_warm_sandbox: Reuse a pre-warmed slot after a deterministic
            ``HOME``/``TMPDIR`` wipe (fast). ``False`` cold-starts a slot.
        workspace_mode: ``clean_scratch`` (default), ``ephemeral_worktree``
            or ``shared_read_only``.
    """
    return {
        "mode": "fresh_session",
        "reuse_warm_sandbox": bool(reuse_warm_sandbox),
        "workspace_mode": _check(workspace_mode, WORKSPACE_MODES, "workspace_mode"),  # type: ignore[typeddict-item]
    }


def fresh_sandbox(
    min_tier: str = "local_process",
    *,
    teardown_on_complete: bool = True,
) -> FreshSandboxPolicy:
    """Create a dedicated cold sandbox of at least ``min_tier`` for this task."""
    return {
        "mode": "fresh_sandbox",
        "min_tier": _check(min_tier, SANDBOX_TIERS, "min_tier"),  # type: ignore[typeddict-item]
        "teardown_on_complete": bool(teardown_on_complete),
    }


def custom_harness(name: str) -> str:
    """Wire string for an operator-configured custom harness (``custom:<name>``)."""
    name = name.strip()
    if not name:
        raise ValueError("custom harness name must not be empty")
    return f"custom:{name}"


def validate_harness(harness: str) -> str:
    """Return ``harness`` if it is a valid wire string, else raise ``ValueError``."""
    if harness in HARNESS_KINDS:
        return harness
    if harness.startswith("custom:") and len(harness) > len("custom:"):
        return harness
    raise ValueError(
        f"invalid harness {harness!r}; expected one of {', '.join(HARNESS_KINDS)} or custom:<name>"
    )


def task_request(
    harness: str,
    prompt: str,
    *,
    policy: Optional[SessionPolicy] = None,
    fallback_harnesses: Optional[Iterable[str]] = None,
    payer: Optional[str] = None,
    min_tier: Optional[str] = None,
    isolation_mode: Optional[str] = None,
    sandbox_tier: Optional[str] = None,
    **fields: Any,
) -> TaskRequest:
    """Build a :class:`~agent_swarm.types.TaskRequest`, omitting ``None`` fields.

    Extra keyword arguments (``tenant_id``, ``multi_tenant``, ``priority``,
    ``model``, ``workspace``, ``env``, ``timeout_ms``, ``budget_micro_usd``,
    ``capsule``, ``metadata``, ``task_id``, ``required_capabilities``,
    ``mcp_servers``) are copied through verbatim.
    """
    req: Dict[str, Any] = {"harness": validate_harness(harness), "prompt": prompt}
    if policy is not None:
        req["policy"] = dict(policy)
    if fallback_harnesses is not None:
        req["fallback_harnesses"] = [validate_harness(h) for h in fallback_harnesses]
    if payer is not None:
        req["payer"] = _check(payer, PAYER_MODES, "payer")
    if min_tier is not None:
        req["min_tier"] = _check(min_tier, SANDBOX_TIERS, "min_tier")
    if isolation_mode is not None:
        req["isolation_mode"] = _check(isolation_mode, ISOLATION_MODES, "isolation_mode")
    if sandbox_tier is not None:
        req["sandbox_tier"] = _check(sandbox_tier, SANDBOX_TIERS, "sandbox_tier")
    for key, value in fields.items():
        if value is None:
            continue
        req[key] = dict(value) if isinstance(value, Mapping) else value
    return req  # type: ignore[return-value]
