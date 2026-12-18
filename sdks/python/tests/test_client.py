"""Tests for AsyncSwarmClient against a local loopback HTTP server on 127.0.0.1."""

from __future__ import annotations

import base64
import json
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

import httpx
import pytest

from agent_swarm import (
    PROTOBUF_CONTENT_TYPE,
    AsyncSwarmClient,
    SwarmApiError,
    SwarmStreamError,
    fresh_sandbox,
    reuse,
    task_request,
)
from agent_swarm.proto import (
    decode_task_request,
    encode_api_error,
    encode_cancel_response,
    encode_close_session_response,
    encode_length_delimited_frame,
    encode_pool_status,
    encode_quota_status,
    encode_session_capsule,
    encode_submit_response,
    encode_swarm_event,
    encode_task_result,
    encode_task_status_response,
)

TOKEN = "test-token-not-a-secret"


def _result(**over: Any) -> Dict[str, Any]:
    r: Dict[str, Any] = {
        "task_id": "tsk_1",
        "session_id": "ses_1",
        "slot_id": "slot_0",
        "harness": "custom:echo",
        "tier": "local_process",
        "status": "completed",
        "output": "hello",
        "error": None,
        "fence": 1,
        "usage": {"input_tokens": 3, "output_tokens": 5, "cached_input_tokens": 0, "cost_micro_usd": 0},
        "auth_slot": None,
        "loss_report": None,
        "last_event_seq": 4,
    }
    r.update(over)
    return r


def _event(seq: int, type_: str, **fields: Any) -> Dict[str, Any]:
    return {"seq": seq, "task_id": "tsk_1", "session_id": "ses_1", "ts_ms": 1_700_000_000_000 + seq, "type": type_, **fields}


def _pb_resp(status: int, content: bytes) -> httpx.Response:
    return httpx.Response(status, headers={"content-type": PROTOBUF_CONTENT_TYPE}, content=content)


def _pb_stream(events: List[Dict[str, Any]]) -> bytes:
    return b"".join(encode_length_delimited_frame(encode_swarm_event(e)) for e in events)


def _pb_sse(events: List[Dict[str, Any]], *, keepalive: bool = False) -> bytes:
    out = []
    if keepalive:
        out.append(": keep-alive\n\n")
    for e in events:
        b64 = base64.b64encode(encode_swarm_event(e)).decode("ascii")
        out.append(f"id: {e['seq']}\nevent: {e['type']}\ndata: {b64}\n\n")
    return "".join(out).encode()


def _sse(events: List[Dict[str, Any]], *, keepalive: bool = False) -> bytes:
    out = []
    if keepalive:
        out.append(": keep-alive\n\n")
    for e in events:
        out.append(f"id: {e['seq']}\nevent: {e['type']}\ndata: {json.dumps(e)}\n\n")
    return "".join(out).encode()


class _LoopbackServer:
    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler
        outer = self

        class _RequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _dispatch(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                port = outer._server.server_address[1]
                req = httpx.Request(
                    self.command,
                    f"http://127.0.0.1:{port}{self.path}",
                    headers=[(k, v) for k, v in self.headers.items()],
                    content=body,
                )
                try:
                    resp = outer._handler(req)
                except ConnectionError:
                    self.close_connection = True
                    return
                payload = resp.content
                self.send_response(resp.status_code)
                has_len = False
                for k, v in resp.headers.multi_items():
                    kl = k.lower()
                    if kl in ("transfer-encoding", "connection"):
                        continue
                    if kl == "content-length":
                        has_len = True
                    self.send_header(k, v)
                if not has_len:
                    self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _RequestHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        port = self._server.server_address[1]
        return f"http://127.0.0.1:{port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


@asynccontextmanager
async def _client(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    wire_format: str = "protobuf",
    token: Optional[str] = TOKEN,
) -> AsyncIterator[AsyncSwarmClient]:
    server = _LoopbackServer(handler)
    client = AsyncSwarmClient(server.base_url, token, wire_format=wire_format)  # type: ignore[arg-type]
    try:
        yield client
    finally:
        await client.aclose()
        server.close()


async def test_submit_sends_protobuf_and_auth() -> None:
    seen: Dict[str, Any] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["method"] = req.method
        seen["path"] = req.url.path
        seen["auth"] = req.headers.get("authorization")
        seen["content_type"] = req.headers.get("content-type")
        seen["accept"] = req.headers.get("accept")
        seen["body"] = decode_task_request(req.content)
        return _pb_resp(
            202,
            encode_submit_response(
                {"task_id": "tsk_1", "events_url": "/v1/tasks/tsk_1/events", "status_url": "/v1/tasks/tsk_1"}
            ),
        )

    async with _client(handler) as c:
        resp = await c.submit(
            task_request(
                "codex",
                "hi",
                policy=reuse("ses_9", expected_fence=4, on_missing="import_capsule_to_fresh"),
                tenant_id=None,
            )
        )
    assert resp["task_id"] == "tsk_1"
    assert seen["method"] == "POST" and seen["path"] == "/v1/tasks"
    assert seen["auth"] == f"Bearer {TOKEN}"
    assert seen["content_type"] == PROTOBUF_CONTENT_TYPE
    assert seen["accept"] == PROTOBUF_CONTENT_TYPE
    assert seen["body"] == {
        "harness": "codex",
        "prompt": "hi",
        "policy": {
            "mode": "reuse_session",
            "session_id": "ses_9",
            "on_missing": "import_capsule_to_fresh",
            "expected_fence": 4,
        },
    }


async def test_run_uses_wait_true_and_returns_protobuf_result() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.params.get("wait") == "true"
        assert req.headers.get("content-type") == PROTOBUF_CONTENT_TYPE
        assert decode_task_request(req.content)["policy"] == {
            "mode": "fresh_sandbox",
            "min_tier": "container",
            "teardown_on_complete": True,
        }
        return _pb_resp(200, encode_task_result(_result()))

    async with _client(handler) as c:
        res = await c.run(task_request("custom:echo", "x", policy=fresh_sandbox("container")))
    assert res["output"] == "hello"
    assert res["fence"] == 1
    assert res["usage"]["output_tokens"] == 5


async def test_json_wire_format_compatibility() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("content-type") == "application/json"
        assert req.headers.get("accept") == "application/json"
        assert json.loads(req.content) == {"harness": "codex", "prompt": "hi"}
        return httpx.Response(200, json=_result(harness="codex"))

    async with _client(handler, wire_format="json") as c:
        res = await c.run(task_request("codex", "hi"))
    assert res["harness"] == "codex"


async def test_api_error_is_typed_protobuf_and_json() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return _pb_resp(409, encode_api_error("STALE_FENCE", "expected 3, current 4"))

    async with _client(handler) as c:
        with pytest.raises(SwarmApiError) as ei:
            await c.run(task_request("codex", "x", policy=reuse("ses_1", expected_fence=3)))
    err = ei.value
    assert (err.code, err.status) == ("STALE_FENCE", 409)
    assert "expected 3" in err.message
    assert not err.retryable


async def test_api_error_without_envelope_falls_back_to_http_code() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="bad gateway")

    async with _client(handler) as c:
        with pytest.raises(SwarmApiError) as ei:
            await c.pool_status()
    assert ei.value.code == "HTTP_502"
    assert ei.value.status == 502


async def test_resource_exhausted_is_retryable() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return _pb_resp(429, encode_api_error("RESOURCE_EXHAUSTED", "all slots cooling down"))

    async with _client(handler) as c:
        with pytest.raises(SwarmApiError) as ei:
            await c.submit(task_request("codex", "x"))
    assert ei.value.retryable


async def test_get_task_and_ids_are_path_encoded() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.raw_path == b"/v1/tasks/tsk%20odd"
        return _pb_resp(
            200,
            encode_task_status_response({"task_id": "tsk odd", "state": "running", "result": None, "error": None}),
        )

    async with _client(handler) as c:
        for bad in (".", "..", "tsk/odd", "tsk\\odd", "tsk\x00odd"):
            with pytest.raises(ValueError):
                await c.get_task(bad)
        st = await c.get_task("tsk odd")
    assert st["state"] == "running"


async def test_session_and_task_endpoints() -> None:
    calls: List[tuple[str, str]] = []
    capsule = {
        "version": 1,
        "session_id": "ses_1",
        "source_harness": "codex",
        "fence": 2,
        "exported_at_ms": 1,
        "turns": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}],
        "summary": None,
        "native_handle": "thread-abc",
        "workspace_ref": None,
        "metadata": {},
    }

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.url.path.endswith("/capsule"):
            return _pb_resp(200, encode_session_capsule(capsule))
        if req.method == "DELETE":
            return _pb_resp(200, encode_close_session_response(True))
        return _pb_resp(200, encode_cancel_response(req.url.path.startswith("/v1/sessions")))

    async with _client(handler) as c:
        assert await c.cancel_session("ses_1") is True
        assert await c.cancel_task("tsk_1") is False
        cap = await c.export_capsule("ses_1")
        assert await c.close_session("ses_1") is True
    assert cap["turns"][1]["content"] == "hello"
    assert calls == [
        ("POST", "/v1/sessions/ses_1/cancel"),
        ("POST", "/v1/tasks/tsk_1/cancel"),
        ("GET", "/v1/sessions/ses_1/capsule"),
        ("DELETE", "/v1/sessions/ses_1"),
    ]


async def test_capsule_handoff_roundtrip_into_task_request() -> None:
    capsule = {
        "version": 1,
        "session_id": "ses_1",
        "source_harness": "codex",
        "fence": 2,
        "exported_at_ms": 1,
        "turns": [],
        "summary": "s",
        "native_handle": None,
        "workspace_ref": None,
        "metadata": {},
    }

    def handler(req: httpx.Request) -> httpx.Response:
        body = decode_task_request(req.content)
        assert body["capsule"] == capsule
        assert body["harness"] == "open_code"
        return _pb_resp(
            200,
            encode_task_result(
                _result(
                    harness="open_code",
                    loss_report={
                        "source_harness": "codex",
                        "target_harness": "open_code",
                        "mode": "prompt_envelope",
                        "turns_carried": 0,
                        "turns_dropped": 0,
                        "native_state_dropped": False,
                        "notes": [],
                    },
                )
            ),
        )

    async with _client(handler) as c:
        res = await c.run(task_request("open_code", "continue", capsule=capsule))
    assert res["loss_report"] is not None
    assert res["loss_report"]["mode"] == "prompt_envelope"


async def test_pool_quota_health_metrics() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/v1/pool/status":
            return _pb_resp(
                200,
                encode_pool_status(
                    {
                        "slots": [
                            {
                                "slot_id": "slot_0",
                                "harness": "codex",
                                "tier": "container",
                                "state": "idle",
                                "session_id": None,
                                "tasks_served": 7,
                                "dedicated": False,
                            }
                        ],
                        "queue_depth": 0,
                        "live_sessions": 1,
                    }
                ),
            )
        if p == "/v1/quota/status":
            return _pb_resp(
                200,
                encode_quota_status(
                    {
                        "auth_slots": [
                            {
                                "slot_id": "a",
                                "provider": "codex",
                                "account": "team-1",
                                "payer": "native_subscription",
                                "used_pct": 87.5,
                                "cooldown_until_ms": None,
                                "reset_at_ms": 1_700_000_600_000,
                                "in_flight": 1,
                                "total_leases": 12,
                                "exhaustions": 0,
                                "healthy": True,
                            }
                        ],
                        "ledger": [
                            {
                                "scope": {"tenant": "acme", "payer": "managed_api"},
                                "budget_micro_usd": 1_000_000,
                                "remaining_micro_usd": 750_000,
                                "reserved_micro_usd": 50_000,
                                "spent_micro_usd": 200_000,
                                "input_tokens": 10,
                                "output_tokens": 20,
                                "cached_input_tokens": 5,
                                "tasks": 2,
                            }
                        ],
                    }
                ),
            )
        if p == "/healthz":
            return httpx.Response(200, json={"status": "ok", "version": "0.2.0"})
        if p == "/metrics":
            return httpx.Response(200, text="# TYPE agent_swarm_tasks_total counter\nagent_swarm_tasks_total 3\n")
        return _pb_resp(404, encode_api_error("NOT_FOUND", p))

    async with _client(handler) as c:
        pool = await c.pool_status()
        quota = await c.quota_status()
        health = await c.health()
        metrics = await c.metrics()
    assert pool["slots"][0]["tasks_served"] == 7
    assert pool["slots"][0]["dedicated"] is False
    slot = quota["auth_slots"][0]
    assert (slot["provider"], slot["used_pct"], slot["healthy"]) == ("codex", 87.5, True)
    entry = quota["ledger"][0]
    assert entry["scope"] == {"tenant": "acme", "payer": "managed_api"}
    assert entry["remaining_micro_usd"] == 750_000
    assert health == {"status": "ok", "version": "0.2.0"}
    assert "agent_swarm_tasks_total 3" in metrics


async def test_no_token_sends_no_authorization() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert "authorization" not in req.headers
        return httpx.Response(200, json={"status": "ok", "version": "x"})

    async with _client(handler, token=None) as c:
        assert (await c.health())["status"] == "ok"


async def test_stream_events_protobuf_frames_until_finished() -> None:
    events = [
        _event(1, "queued", position=0),
        _event(2, "routed", slot_id="slot_0", harness="codex", tier="local_process", policy="fresh_session"),
        _event(3, "agent_message_chunk", text="hel"),
        _event(4, "agent_message_chunk", text="lo"),
        _event(5, "finished", status="completed", error=None),
        _event(6, "log", level="info", message="must not be yielded"),
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/v1/tasks/tsk_1/events"
        assert req.url.params.get("after_seq") == "0"
        assert PROTOBUF_CONTENT_TYPE in req.headers["accept"]
        return httpx.Response(200, headers={"content-type": PROTOBUF_CONTENT_TYPE}, content=_pb_stream(events))

    async with _client(handler) as c:
        got = [e async for e in c.stream_events("tsk_1")]
    assert [e["seq"] for e in got] == [1, 2, 3, 4, 5]
    assert "".join(e.get("text", "") for e in got) == "hello"
    assert got[-1]["type"] == "finished"


async def test_stream_events_protobuf_base64_sse_and_json_sse() -> None:
    events = [
        _event(1, "queued", position=0),
        _event(2, "agent_message_chunk", text="pb-sse"),
        _event(3, "finished", status="completed", error=None),
    ]

    def pb_sse_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "x-swarm-format": "protobuf"},
            content=_pb_sse(events, keepalive=True),
        )

    async with _client(pb_sse_handler) as c:
        got = [e async for e in c.stream_events("tsk_1")]
    assert [e["seq"] for e in got] == [1, 2, 3]
    assert got[1]["text"] == "pb-sse"

    def json_sse_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["accept"] == "text/event-stream"
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(events, keepalive=True))

    async with _client(json_sse_handler, wire_format="json") as c:
        got_json = [e async for e in c.stream_events("tsk_1")]
    assert [e["seq"] for e in got_json] == [1, 2, 3]


async def test_stream_events_resumes_after_drop_without_duplicates() -> None:
    requests: List[httpx.Request] = []
    first = [_event(1, "queued", position=0), _event(2, "agent_message_chunk", text="a")]
    second = [
        _event(2, "agent_message_chunk", text="a"),
        _event(3, "agent_message_chunk", text="b"),
        _event(4, "finished", status="completed", error=None),
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        requests.append(req)
        body = first if len(requests) == 1 else second
        return httpx.Response(200, headers={"content-type": PROTOBUF_CONTENT_TYPE}, content=_pb_stream(body))

    async with _client(handler) as c:
        got = [e async for e in c.stream_events("tsk_1", reconnect_delay=0)]
    assert [e["seq"] for e in got] == [1, 2, 3, 4]
    assert len(requests) == 2
    assert requests[1].url.params.get("after_seq") == "2"
    assert requests[1].headers.get("last-event-id") == "2"


async def test_stream_events_after_seq_skips_old_events() -> None:
    events = [
        _event(1, "queued", position=0),
        _event(2, "agent_message_chunk", text="x"),
        _event(3, "finished", status="completed", error=None),
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.params.get("after_seq") == "2"
        assert req.headers.get("last-event-id") == "2"
        return httpx.Response(200, headers={"content-type": PROTOBUF_CONTENT_TYPE}, content=_pb_stream(events))

    async with _client(handler) as c:
        got = [e async for e in c.stream_events("tsk_1", after_seq=2)]
    assert [e["seq"] for e in got] == [3]


async def test_stream_events_without_reconnect_raises_stream_error() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": PROTOBUF_CONTENT_TYPE}, content=_pb_stream([_event(1, "queued", position=0)])
        )

    async with _client(handler) as c:
        got: List[Dict[str, Any]] = []
        with pytest.raises(SwarmStreamError) as ei:
            async for e in c.stream_events("tsk_1", reconnect=False):
                got.append(e)
    assert [e["seq"] for e in got] == [1]
    assert ei.value.last_seq == 1


async def test_stream_events_gives_up_after_max_reconnects_without_progress() -> None:
    count = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        count["n"] += 1
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=b": idle\n\n")

    async with _client(handler) as c:
        with pytest.raises(SwarmStreamError):
            async for _ in c.stream_events("tsk_1", max_reconnects=2, reconnect_delay=0):
                pass
    assert count["n"] == 3


async def test_stream_events_unknown_task_raises_api_error() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return _pb_resp(404, encode_api_error("TASK_NOT_FOUND", "task `tsk_missing` not found"))

    async with _client(handler) as c:
        with pytest.raises(SwarmApiError) as ei:
            async for _ in c.stream_events("tsk_missing"):
                pass
    assert (ei.value.code, ei.value.status) == ("TASK_NOT_FOUND", 404)


async def test_stream_events_transport_error_reconnects() -> None:
    state = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] == 1:
            raise ConnectionResetError("refused")
        return httpx.Response(
            200,
            headers={"content-type": PROTOBUF_CONTENT_TYPE},
            content=_pb_stream([_event(1, "finished", status="cancelled", error="cancelled")]),
        )

    async with _client(handler) as c:
        got = [e async for e in c.stream_events("tsk_1", reconnect_delay=0)]
    assert got[0]["status"] == "cancelled"
    assert state["n"] == 2


async def test_run_with_mcp_servers_and_tool_telemetry() -> None:
    seen: Dict[str, Any] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["req"] = decode_task_request(req.content)
        return _pb_resp(
            200,
            encode_task_result(
                _result(
                    tool_calls_count=3,
                    tool_names=["read_file", "platform_quote"],
                    web_searches_count=1,
                )
            ),
        )

    async with _client(handler) as c:
        assert TOKEN not in repr(c)
        got = await c.run(
            task_request(
                "acp_v1",
                "check quote",
                mcp_servers=[
                    {
                        "name": "platform",
                        "transport": {
                            "type": "http",
                            "url": "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
                            "headers": {"Authorization": "Bearer mcp-py-client-canary"},
                        },
                    }
                ],
            )
        )

    assert got["tool_calls_count"] == 3
    assert got["tool_names"] == ["read_file", "platform_quote"]
    assert got["web_searches_count"] == 1
    assert seen["req"]["mcp_servers"] == [
        {
            "name": "platform",
            "transport": {
                "type": "http",
                "url": "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
                "headers": {"Authorization": "Bearer mcp-py-client-canary"},
            },
        }
    ]
