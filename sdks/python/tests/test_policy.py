"""Tests for policy builders, task_request and the SSE parser."""

from __future__ import annotations

from typing import AsyncIterator, Iterable

import pytest

from agent_swarm import (
    SwarmApiError,
    custom_harness,
    fresh_sandbox,
    fresh_session,
    parse_sse,
    reuse,
    task_request,
    validate_harness,
)


def test_reuse_defaults_to_fail() -> None:
    assert reuse("ses_1") == {"mode": "reuse_session", "session_id": "ses_1", "on_missing": "fail"}


def test_reuse_with_fence_and_recovery() -> None:
    p = reuse("ses_1", expected_fence=7, on_missing="start_fresh")
    assert p == {"mode": "reuse_session", "session_id": "ses_1", "on_missing": "start_fresh", "expected_fence": 7}


@pytest.mark.parametrize("bad", [{"session_id": ""}, {"session_id": "s", "on_missing": "retry"}, {"session_id": "s", "expected_fence": -1}])
def test_reuse_rejects_invalid(bad: dict) -> None:
    with pytest.raises(ValueError):
        reuse(**bad)


def test_fresh_session_defaults_match_server_default() -> None:
    assert fresh_session() == {"mode": "fresh_session", "reuse_warm_sandbox": True, "workspace_mode": "clean_scratch"}
    assert fresh_session(reuse_warm_sandbox=False, workspace_mode="ephemeral_worktree") == {
        "mode": "fresh_session",
        "reuse_warm_sandbox": False,
        "workspace_mode": "ephemeral_worktree",
    }
    with pytest.raises(ValueError):
        fresh_session(workspace_mode="tmpfs")


def test_fresh_sandbox() -> None:
    assert fresh_sandbox() == {"mode": "fresh_sandbox", "min_tier": "local_process", "teardown_on_complete": True}
    assert fresh_sandbox("micro_vm", teardown_on_complete=False)["teardown_on_complete"] is False
    with pytest.raises(ValueError):
        fresh_sandbox("vm")


def test_harness_validation() -> None:
    for h in ("acp_v1", "codex", "claude_code", "open_code", "goose", "custom:echo"):
        assert validate_harness(h) == h
    for bad in ("", "custom:", "claude", "gpt"):
        with pytest.raises(ValueError):
            validate_harness(bad)
    assert custom_harness(" echo ") == "custom:echo"
    with pytest.raises(ValueError):
        custom_harness("  ")


def test_task_request_omits_none_and_validates() -> None:
    req = task_request(
        "codex",
        "do it",
        policy=fresh_session(),
        fallback_harnesses=["open_code", "custom:local"],
        payer="byok_api",
        min_tier="container",
        tenant_id="t1",
        model=None,
        budget_micro_usd=250_000,
        multi_tenant=True,
        env={"FOO": "bar"},
    )
    assert req == {
        "harness": "codex",
        "prompt": "do it",
        "policy": {"mode": "fresh_session", "reuse_warm_sandbox": True, "workspace_mode": "clean_scratch"},
        "fallback_harnesses": ["open_code", "custom:local"],
        "payer": "byok_api",
        "min_tier": "container",
        "tenant_id": "t1",
        "budget_micro_usd": 250_000,
        "multi_tenant": True,
        "env": {"FOO": "bar"},
    }
    with pytest.raises(ValueError):
        task_request("codex", "x", payer="free")
    with pytest.raises(ValueError):
        task_request("codex", "x", fallback_harnesses=["nope"])


def test_api_error_repr_and_from_body() -> None:
    e = SwarmApiError.from_body(404, {"error": {"code": "SESSION_NOT_FOUND", "message": "ses_x"}})
    assert e.code == "SESSION_NOT_FOUND" and e.status == 404 and e.message == "ses_x"
    assert "SESSION_NOT_FOUND" in repr(e)
    e2 = SwarmApiError.from_body(500, ["not", "an", "envelope"], "boom")
    assert e2.code == "HTTP_500" and e2.message == "boom"


async def _lines(items: Iterable[str]) -> AsyncIterator[str]:
    for item in items:
        yield item


async def test_sse_parser_multiline_comments_and_ids() -> None:
    raw = [
        ": comment",
        "retry: 1500",
        "id: 7",
        "event: agent_message_chunk",
        'data: {"a":',
        "data: 1}",
        "",
        "data:no-space",
        "",
        "event: ignored-without-data",
        "",
        "data: trailing-not-dispatched",
    ]
    msgs = [m async for m in parse_sse(_lines(raw))]
    assert len(msgs) == 2
    assert msgs[0].event == "agent_message_chunk"
    assert msgs[0].data == '{"a":\n1}'
    assert msgs[0].id == "7"
    assert msgs[0].retry == 1500
    assert msgs[1].event == "message"
    assert msgs[1].data == "no-space"
    assert msgs[1].id == "7"  # last event id persists
