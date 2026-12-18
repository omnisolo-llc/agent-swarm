/** Minimal, spec-compliant Server-Sent Events parser (WHATWG HTML §9.2). */

export interface SseMessage {
  event: string;
  data: string;
  id?: string;
  retry?: number;
}

/**
 * Incremental SSE parser. Feed decoded text chunks with {@link push}; it
 * returns every message completed by that chunk. Handles `\n`, `\r\n` and
 * `\r` line endings split across chunk boundaries.
 */
export const MAX_SSE_EVENT_BYTES = 16 * 1024 * 1024;

export class SseParser {
  private buffer = "";
  private scanOffset = 0;
  private event = "";
  private data: string[] = [];
  private dataLen = 0;
  private hasData = false;
  private lastId: string | undefined;
  private retry: number | undefined;
  private pendingCR = false;

  constructor(private readonly maxEventBytes = MAX_SSE_EVENT_BYTES) {}

  push(chunk: string): SseMessage[] {
    const out: SseMessage[] = [];
    let text = chunk;
    if (this.pendingCR && text.startsWith("\n")) {
      text = text.slice(1);
    }
    this.pendingCR = false;
    if (this.buffer.length + text.length > this.maxEventBytes) {
      throw new RangeError("SSE line exceeds maximum size");
    }
    this.buffer += text;
    let start = 0;
    for (let i = this.scanOffset; i < this.buffer.length; i++) {
      const ch = this.buffer.charCodeAt(i);
      if (ch !== 10 && ch !== 13) continue;
      const line = this.buffer.slice(start, i);
      if (ch === 13) {
        if (i + 1 < this.buffer.length) {
          if (this.buffer.charCodeAt(i + 1) === 10) i++;
        } else {
          this.pendingCR = true;
        }
      }
      start = i + 1;
      const msg = this.line(line);
      if (msg) out.push(msg);
    }
    this.buffer = this.buffer.slice(start);
    this.scanOffset = this.buffer.length;
    return out;
  }

  private line(line: string): SseMessage | undefined {
    if (line === "") {
      let msg: SseMessage | undefined;
      if (this.hasData) {
        msg = { event: this.event || "message", data: this.data.join("\n") };
        if (this.lastId !== undefined) msg.id = this.lastId;
        if (this.retry !== undefined) msg.retry = this.retry;
      }
      this.event = "";
      this.data = [];
      this.dataLen = 0;
      this.hasData = false;
      this.retry = undefined;
      return msg;
    }
    if (line.startsWith(":")) return undefined;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "event":
        this.event = value;
        break;
      case "data":
        this.dataLen += value.length + 1;
        if (this.dataLen > this.maxEventBytes) {
          throw new RangeError("SSE event payload exceeds maximum size");
        }
        this.data.push(value);
        this.hasData = true;
        break;
      case "id":
        if (!value.includes("\u0000")) this.lastId = value;
        break;
      case "retry":
        if (/^\d+$/.test(value)) this.retry = Number(value);
        break;
      default:
        break;
    }
    return undefined;
  }
}

/** Parse a byte stream into SSE messages. */
export async function* parseSseStream(
  body: ReadableStream<Uint8Array>,
  signal?: AbortSignal,
): AsyncGenerator<SseMessage, void, undefined> {
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8");
  const parser = new SseParser();
  const onAbort = (): void => {
    void reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      for (const msg of parser.push(decoder.decode(value, { stream: true }))) yield msg;
    }
    const tail = decoder.decode();
    if (tail) for (const msg of parser.push(tail)) yield msg;
  } finally {
    signal?.removeEventListener("abort", onAbort);
    try {
      await reader.cancel();
    } catch {
      /* already closed */
    }
    reader.releaseLock();
  }
}
