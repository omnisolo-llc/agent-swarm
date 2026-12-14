"""Async HTTP/Protobuf client for ``agent-swarmd``."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any, AsyncIterator, Callable, Dict, Literal, Mapping, Optional, Union
from urllib.parse import quote

import httpx

from .errors import SwarmApiError, SwarmStreamError
from .proto import (
    PROTOBUF_CONTENT_TYPE,
    ProtoDecodeError,
    decode_api_error,
    decode_cancel_response,
    decode_close_session_response,
    decode_length_delimited_frames,
    decode_pool_status,
    decode_quota_status,
    decode_session_capsule,
    decode_submit_response,
    decode_swarm_event,
    decode_task_result,
    decode_task_status_response,
    encode_task_request,
)
from .sse import parse_sse
from .types import (
    TERMINAL_EVENT,
    Health,
    PoolStatus,
    QuotaStatus,
    SessionCapsule,
    SubmitResponse,
    SwarmEvent,
    TaskRequest,
    TaskResult,
    TaskStatusResponse,
)

__all__ = ["AsyncSwarmClient", "DEFAULT_TIMEOUT"]

#: Default per-request timeout (seconds). Blocking calls (``run``) and event
#: streams disable the read timeout instead.
DEFAULT_TIMEOUT = 30.0

_USER_AGENT = "agent-swarm-py/0.2.0"


def _seg(value: str) -> str:
    """Percent-encode one path segment (ids are opaque strings)."""
    if not value:
        raise ValueError("identifier must not be empty")
    return quote(value, safe="")


def _media_type(resp: httpx.Response) -> str:
    return resp.headers.get("content-type", "").split(";")[0].strip().lower()


def _is_protobuf_type(media: str) -> bool:
    return media in (PROTOBUF_CONTENT_TYPE, "application/protobuf")


class AsyncSwarmClient:
    """Thin async Protobuf/HTTP client for the agent-swarm v1 control-plane API.

    Communicates with ``agent-swarmd`` over binary Protobuf
    (``application/x-protobuf``) defined in ``proto/agent_swarm/v1/swarm.proto``
    by default, with optional JSON/SSE interoperability.

    Args:
        base_url: Server root, e.g. ``http://127.0.0.1:7878``.
        token: Bearer token (sent as ``Authorization: Bearer <token>``). ``None``
            sends no credentials (only ``/healthz`` is unauthenticated).
        transport: Optional ``httpx.AsyncBaseTransport`` (e.g. a custom
            ``httpx.AsyncHTTPTransport`` or Unix-socket transport).
        timeout: Default request timeout in seconds.
        headers: Extra headers added to every request.
        client: Bring your own ``httpx.AsyncClient`` (``base_url``/``transport``
            are then ignored and the client is not closed by :meth:`aclose`).
        wire_format: ``"protobuf"`` (default, ``application/x-protobuf``) or
            ``"json"``.
    """

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Optional[Mapping[str, str]] = None,
        client: Optional[httpx.AsyncClient] = None,
        wire_format: Literal["protobuf", "json"] = "protobuf",
    ) -> None:
        if wire_format not in ("protobuf", "json"):
            raise ValueError(f"invalid wire_format {wire_format!r}; expected 'protobuf' or 'json'")
        self._wire_format = wire_format
        default_accept = PROTOBUF_CONTENT_TYPE if wire_format == "protobuf" else "application/json"
        hdrs: Dict[str, str] = {"Accept": default_accept, "User-Agent": _USER_AGENT}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if headers:
            hdrs.update(headers)
        self._headers = hdrs
        self._timeout = timeout
        if client is not None:
            self._http = client
            self._owns_client = False
        else:
            self._http = httpx.AsyncClient(
                base_url=base_url.rstrip("/"),
                transport=transport,
                timeout=timeout,
            )
            self._owns_client = True

    # -- lifecycle ---------------------------------------------------------

    async def aclose(self) -> None:
        """Close the underlying HTTP client (if owned)."""
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> "AsyncSwarmClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        return f"AsyncSwarmClient(base_url={str(self._http.base_url)!r}, wire_format={self._wire_format!r})"

    # -- plumbing ----------------------------------------------------------

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        pb_decoder: Optional[Callable[[bytes], Any]] = None,
        accept_override: Optional[str] = None,
        params: Optional[Mapping[str, Any]] = None,
        timeout: Union[float, httpx.Timeout, None, object] = ...,
    ) -> Any:
        headers = dict(self._headers)
        if accept_override is not None:
            headers["Accept"] = accept_override
        kwargs: Dict[str, Any] = {"headers": headers}
        if json_body is not None:
            if self._wire_format == "protobuf":
                headers["Content-Type"] = PROTOBUF_CONTENT_TYPE
                kwargs["content"] = encode_task_request(json_body)
            else:
                kwargs["json"] = json_body
        if params:
            kwargs["params"] = params
        if timeout is not ...:
            kwargs["timeout"] = timeout
        resp = await self._http.request(method, path, **kwargs)
        return self._decode(resp, pb_decoder=pb_decoder)

    @staticmethod
    def _decode(resp: httpx.Response, *, pb_decoder: Optional[Callable[[bytes], Any]] = None) -> Any:
        media = _media_type(resp)
        if _is_protobuf_type(media):
            raw = resp.content
            if resp.is_success:
                if pb_decoder is None:
                    raise SwarmApiError("PROTOCOL_ERROR", "unexpected protobuf response body", resp.status_code)
                try:
                    return pb_decoder(raw)
                except ProtoDecodeError as exc:
                    raise SwarmApiError("PROTOCOL_ERROR", f"malformed protobuf response: {exc}", resp.status_code) from exc
            try:
                err = decode_api_error(raw)
            except ProtoDecodeError:
                err = {"code": f"HTTP_{resp.status_code}", "message": ""}
            code = err.get("code") or f"HTTP_{resp.status_code}"
            raise SwarmApiError(code, err.get("message", ""), resp.status_code)

        body: Any = None
        text = resp.text
        if text:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
        if resp.is_success:
            if body is None and text:
                raise SwarmApiError("PROTOCOL_ERROR", "expected a JSON response body", resp.status_code)
            return body
        raise SwarmApiError.from_body(resp.status_code, body, text)

    # -- tasks -------------------------------------------------------------

    async def submit(self, task: Union[TaskRequest, Mapping[str, Any]]) -> SubmitResponse:
        """Enqueue a task. Returns ``{task_id, events_url, status_url}`` (HTTP 202)."""
        return await self._request("POST", "/v1/tasks", json_body=dict(task), pb_decoder=decode_submit_response)

    async def run(
        self,
        task: Union[TaskRequest, Mapping[str, Any]],
        *,
        timeout: Optional[float] = None,
    ) -> TaskResult:
        """Submit a task and block until it finishes (``?wait=true``).

        A ``failed``/``cancelled`` task is returned as a normal ``TaskResult``
        (inspect ``status``/``error``); admission failures such as
        ``STALE_FENCE`` or ``BUDGET_EXCEEDED`` raise :class:`SwarmApiError`.

        Args:
            timeout: Client-side read timeout in seconds; ``None`` waits
                indefinitely (rely on the task's own ``timeout_ms``).
        """
        t = httpx.Timeout(self._timeout, read=timeout)
        return await self._request(
            "POST",
            "/v1/tasks",
            json_body=dict(task),
            pb_decoder=decode_task_result,
            params={"wait": "true"},
            timeout=t,
        )

    async def get_task(self, task_id: str) -> TaskStatusResponse:
        """Fetch task state (``queued|running|completed|failed|cancelled``) and result."""
        return await self._request("GET", f"/v1/tasks/{_seg(task_id)}", pb_decoder=decode_task_status_response)

    async def cancel_task(self, task_id: str) -> bool:
        """Cancel a queued or running task. Returns whether anything was cancelled."""
        body = await self._request(
            "POST", f"/v1/tasks/{_seg(task_id)}/cancel", pb_decoder=decode_cancel_response
        )
        return bool(body.get("cancelled", False))

    async def stream_events(
        self,
        task_id: str,
        *,
        after_seq: int = 0,
        reconnect: bool = True,
        max_reconnects: int = 5,
        reconnect_delay: float = 0.25,
    ) -> AsyncIterator[SwarmEvent]:
        """Iterate a task's events (length-delimited Protobuf or SSE) until ``finished``.

        Events with ``seq <= after_seq`` are skipped. If the connection drops
        before ``finished``, the client reconnects with ``after_seq`` set to
        the last seen sequence number (and ``Last-Event-ID``), so every event
        is delivered exactly once and in order.

        Raises:
            SwarmApiError: Non-2xx response (e.g. unknown task).
            SwarmStreamError: The stream ended early and reconnects were
                disabled or exhausted.
        """
        last_seq = max(0, int(after_seq))
        attempts = 0
        stream_timeout = httpx.Timeout(self._timeout, read=None)
        while True:
            headers = dict(self._headers)
            if self._wire_format == "protobuf":
                headers["Accept"] = f"{PROTOBUF_CONTENT_TYPE}, text/event-stream;q=0.9"
            else:
                headers["Accept"] = "text/event-stream"
            headers["Cache-Control"] = "no-cache"
            if last_seq > 0:
                headers["Last-Event-ID"] = str(last_seq)
            got_progress = False
            try:
                async with self._http.stream(
                    "GET",
                    f"/v1/tasks/{_seg(task_id)}/events",
                    params={"after_seq": str(last_seq)},
                    headers=headers,
                    timeout=stream_timeout,
                ) as resp:
                    if not resp.is_success:
                        await resp.aread()
                        self._decode(resp)
                    media = _media_type(resp)
                    if _is_protobuf_type(media):
                        buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            try:
                                frames = decode_length_delimited_frames(chunk, buf)
                            except ProtoDecodeError as exc:
                                raise SwarmStreamError(f"malformed protobuf frame: {exc}", last_seq) from exc
                            for frame in frames:
                                try:
                                    event = decode_swarm_event(frame)
                                except ProtoDecodeError as exc:
                                    raise SwarmStreamError(f"malformed protobuf event: {exc}", last_seq) from exc
                                seq = int(event.get("seq", 0) or 0)
                                if seq and seq <= last_seq:
                                    continue
                                if seq:
                                    last_seq = seq
                                got_progress = True
                                yield event  # type: ignore[misc]
                                if event.get("type") == TERMINAL_EVENT:
                                    return
                        if buf:
                            raise SwarmStreamError("truncated protobuf event frame", last_seq)
                    else:
                        pb_sse = resp.headers.get("x-swarm-format", "").strip().lower() == "protobuf"
                        async for msg in parse_sse(resp.aiter_lines()):
                            if not msg.data:
                                continue
                            if pb_sse:
                                try:
                                    event = decode_swarm_event(base64.b64decode(msg.data))
                                except (ValueError, ProtoDecodeError) as exc:
                                    raise SwarmStreamError(f"malformed protobuf SSE event: {exc}", last_seq) from exc
                            else:
                                try:
                                    event = json.loads(msg.data)
                                except ValueError as exc:
                                    raise SwarmStreamError(f"malformed event JSON: {exc}", last_seq) from exc
                            if not isinstance(event, dict):
                                continue
                            if "type" not in event and msg.event != "message":
                                event["type"] = msg.event
                            seq = int(event.get("seq", 0) or 0)
                            if seq and seq <= last_seq:
                                continue  # duplicate after resume
                            if seq:
                                last_seq = seq
                            got_progress = True
                            yield event  # type: ignore[misc]
                            if event.get("type") == TERMINAL_EVENT:
                                return
            except (httpx.TransportError, httpx.StreamError) as exc:
                failure, cause = f"event stream failed: {exc}", exc
            else:
                failure, cause = "event stream ended before 'finished'", None
            # Consecutive attempts without progress are bounded; a connection
            # that delivered new events resets the budget.
            attempts = 0 if got_progress else attempts + 1
            if not reconnect or attempts > max_reconnects:
                raise SwarmStreamError(failure, last_seq) from cause
            await asyncio.sleep(reconnect_delay * max(1, attempts))

    # -- sessions ----------------------------------------------------------

    async def cancel_session(self, session_id: str) -> bool:
        """Cooperatively cancel the in-flight turn of a live session."""
        body = await self._request(
            "POST", f"/v1/sessions/{_seg(session_id)}/cancel", pb_decoder=decode_cancel_response
        )
        return bool(body.get("cancelled", False))

    async def export_capsule(self, session_id: str) -> SessionCapsule:
        """Export a portable, harness-neutral capsule of a session.

        Pass it as ``TaskRequest.capsule`` to hand the conversation to another
        worker or harness (the result carries a ``loss_report``).
        """
        return await self._request(
            "GET", f"/v1/sessions/{_seg(session_id)}/capsule", pb_decoder=decode_session_capsule
        )

    async def close_session(self, session_id: str) -> bool:
        """Terminate a live session and release its slot."""
        body = await self._request(
            "DELETE", f"/v1/sessions/{_seg(session_id)}", pb_decoder=decode_close_session_response
        )
        return bool(body.get("closed", False))

    # -- operations --------------------------------------------------------

    async def pool_status(self) -> PoolStatus:
        """Warm-pool slots, queue depth and live session count."""
        return await self._request("GET", "/v1/pool/status", pb_decoder=decode_pool_status)

    async def quota_status(self) -> QuotaStatus:
        """Credential-slot rotation state and budget ledger (no secrets)."""
        return await self._request("GET", "/v1/quota/status", pb_decoder=decode_quota_status)

    async def health(self) -> Health:
        """Liveness probe (``/healthz``, unauthenticated)."""
        return await self._request("GET", "/healthz", accept_override="application/json")

    async def metrics(self) -> str:
        """Raw Prometheus text exposition from ``/metrics``."""
        resp = await self._http.get("/metrics", headers={**self._headers, "Accept": "text/plain"})
        if not resp.is_success:
            self._decode(resp)
        return resp.text
