"""Minimal, spec-compliant Server-Sent Events parser (WHATWG HTML §9.2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterable, AsyncIterator, Optional

__all__ = ["SseMessage", "parse_sse"]


@dataclass(frozen=True)
class SseMessage:
    """One dispatched SSE message."""

    event: str
    data: str
    id: Optional[str] = None
    retry: Optional[int] = None


MAX_SSE_EVENT_BYTES = 16 * 1024 * 1024


async def parse_sse(lines: AsyncIterable[str], *, max_event_bytes: int = MAX_SSE_EVENT_BYTES) -> AsyncIterator[SseMessage]:
    """Parse an async iterable of decoded lines into :class:`SseMessage` s.

    Comment lines (``:keep-alive``) are ignored; ``data`` lines are joined with
    ``\\n``; a message is dispatched on a blank line. A trailing message
    without a final blank line is discarded, per the specification.
    """
    event = ""
    data: list[str] = []
    data_len = 0
    last_id: Optional[str] = None
    retry: Optional[int] = None
    has_data = False
    async for raw in lines:
        if len(raw) > max_event_bytes:
            raise ValueError("SSE line exceeds maximum size")
        line = raw.rstrip("\r\n")
        if line == "":
            if has_data:
                yield SseMessage(event=event or "message", data="\n".join(data), id=last_id, retry=retry)
            event, data, data_len, has_data, retry = "", [], 0, False, None
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event = value
        elif field == "data":
            data_len += len(value) + 1
            if data_len > max_event_bytes:
                raise ValueError("SSE event payload exceeds maximum size")
            data.append(value)
            has_data = True
        elif field == "id":
            if "\x00" not in value:
                last_id = value
        elif field == "retry":
            if value.isdigit():
                retry = int(value)
