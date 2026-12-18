import type { SwarmErrorCode } from "./types.js";

const RETRYABLE = new Set<string>([
  "RESOURCE_EXHAUSTED",
  "NO_CAPACITY",
  "QUEUE_FULL",
  "SESSION_BUSY",
  "HARNESS_ERROR",
  "TIMEOUT",
]);

/** Base class for every error thrown by the client. */
export class SwarmError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "SwarmError";
  }
}

/** A non-2xx response from `agent-swarmd`. */
export class SwarmApiError extends SwarmError {
  /** Stable machine-readable code, or `HTTP_<status>` when no envelope was sent. */
  readonly code: SwarmErrorCode;
  /** HTTP status code. */
  readonly status: number;
  /** Server message. */
  readonly detail: string;

  constructor(code: SwarmErrorCode, message: string, status: number) {
    super(`${code} (${status}): ${message}`);
    this.name = "SwarmApiError";
    this.code = code;
    this.status = status;
    this.detail = message;
  }

  /** Whether retrying (possibly elsewhere / later) may succeed. */
  get retryable(): boolean {
    return RETRYABLE.has(this.code);
  }

  /** Build from a decoded `{"error":{"code","message"}}` envelope. */
  static fromBody(status: number, body: unknown, fallbackText = ""): SwarmApiError {
    if (body !== null && typeof body === "object" && "error" in body) {
      const err = (body as { error: unknown }).error;
      if (err !== null && typeof err === "object") {
        const e = err as { code?: unknown; message?: unknown };
        const code = typeof e.code === "string" && e.code ? e.code : `HTTP_${status}`;
        const message = (typeof e.message === "string" ? e.message : fallbackText).trim().slice(0, 512);
        return new SwarmApiError(code, message, status);
      }
    }
    return new SwarmApiError(`HTTP_${status}`, fallbackText.trim().slice(0, 512), status);
  }
}

/** The event stream ended or failed before the terminal `finished` event. */
export class SwarmStreamError extends SwarmError {
  readonly lastSeq: number;

  constructor(message: string, lastSeq: number, options?: { cause?: unknown }) {
    super(`${message} (last_seq=${lastSeq})`, options);
    this.name = "SwarmStreamError";
    this.lastSeq = lastSeq;
  }
}
