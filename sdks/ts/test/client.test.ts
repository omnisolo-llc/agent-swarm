import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  PROTOBUF_CONTENT_TYPE,
  SessionPolicy,
  SseParser,
  SwarmApiError,
  SwarmClient,
  SwarmStreamError,
  customHarness,
  taskRequest,
  validateHarness,
  type SwarmEvent,
  type TaskResult,
} from "../src/index.js";
import {
  decodeTaskRequest,
  encodeApiError,
  encodeCancelResponse,
  encodeCloseSessionResponse,
  encodeLengthDelimitedFrame,
  encodePoolStatus,
  encodeQuotaStatus,
  encodeSessionCapsule,
  encodeSubmitResponse,
  encodeSwarmEvent,
  encodeTaskResult,
  encodeTaskStatusResponse,
} from "../src/proto.js";

const TOKEN = "test-token-not-a-secret";

interface Recorded {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: Buffer;
}

type Handler = (req: Recorded, res: ServerResponse, n: number) => void;

let server: Server;
let baseUrl: string;
let recorded: Recorded[];
let handler: Handler;

beforeEach(async () => {
  recorded = [];
  handler = (_req, res) => pb(res, 500, encodeApiError({ code: "NO_HANDLER", message: "unset" }));
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rec: Recorded = {
        method: req.method ?? "",
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks),
      };
      recorded.push(rec);
      handler(rec, res, recorded.length);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function pb(res: ServerResponse, status: number, body: Uint8Array): void {
  res.writeHead(status, { "content-type": PROTOBUF_CONTENT_TYPE });
  res.end(Buffer.from(body));
}

function pbStream(res: ServerResponse, events: SwarmEvent[], opts: { end?: boolean } = {}): void {
  res.writeHead(200, { "content-type": PROTOBUF_CONTENT_TYPE, "cache-control": "no-cache" });
  for (const e of events) res.write(Buffer.from(encodeLengthDelimitedFrame(encodeSwarmEvent(e))));
  if (opts.end ?? true) res.end();
}

function pbSseFrame(e: SwarmEvent): string {
  const b64 = Buffer.from(encodeSwarmEvent(e)).toString("base64");
  return `id: ${e.seq}\nevent: ${e.type}\ndata: ${b64}\n\n`;
}

function sseFrame(e: SwarmEvent): string {
  return `id: ${e.seq}\nevent: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`;
}

function sse(
  res: ServerResponse,
  events: SwarmEvent[],
  opts: { end?: boolean; preamble?: string; pb?: boolean } = {},
): void {
  const headers: Record<string, string> = { "content-type": "text/event-stream", "cache-control": "no-cache" };
  if (opts.pb) headers["x-swarm-format"] = "protobuf";
  res.writeHead(200, headers);
  if (opts.preamble) res.write(opts.preamble);
  for (const e of events) res.write(opts.pb ? pbSseFrame(e) : sseFrame(e));
  if (opts.end ?? true) res.end();
}

function ev(seq: number, payload: Record<string, unknown>): SwarmEvent {
  return { seq, task_id: "tsk_1", session_id: "ses_1", ts_ms: 1_700_000_000_000 + seq, ...payload } as SwarmEvent;
}

function result(over: Partial<TaskResult> = {}): TaskResult {
  return {
    task_id: "tsk_1",
    session_id: "ses_1",
    slot_id: "slot_0",
    harness: "custom:echo",
    tier: "local_process",
    status: "completed",
    output: "hello",
    error: null,
    fence: 1,
    usage: { input_tokens: 3, output_tokens: 5, cached_input_tokens: 0, cost_micro_usd: 0 },
    auth_slot: null,
    loss_report: null,
    last_event_seq: 4,
    ...over,
  };
}

function client(wireFormat: "protobuf" | "json" = "protobuf"): SwarmClient {
  return new SwarmClient({ baseUrl: `${baseUrl}/`, token: TOKEN, wireFormat });
}

describe("SessionPolicy builders", () => {
  it("reuse defaults to fail and maps camelCase options to snake_case", () => {
    expect(SessionPolicy.reuse("ses_1")).toEqual({ mode: "reuse_session", session_id: "ses_1", on_missing: "fail" });
    expect(SessionPolicy.reuse("ses_1", { onMissing: "import_capsule_to_fresh", expectedFence: 4 })).toEqual({
      mode: "reuse_session",
      session_id: "ses_1",
      on_missing: "import_capsule_to_fresh",
      expected_fence: 4,
    });
  });

  it("freshSession defaults match the server default", () => {
    expect(SessionPolicy.freshSession()).toEqual({
      mode: "fresh_session",
      reuse_warm_sandbox: true,
      workspace_mode: "clean_scratch",
    });
    expect(SessionPolicy.freshSession({ reuseWarmSandbox: false, workspaceMode: "shared_read_only" })).toEqual({
      mode: "fresh_session",
      reuse_warm_sandbox: false,
      workspace_mode: "shared_read_only",
    });
  });

  it("freshSandbox", () => {
    expect(SessionPolicy.freshSandbox({ minTier: "micro_vm" })).toEqual({
      mode: "fresh_sandbox",
      min_tier: "micro_vm",
      teardown_on_complete: true,
    });
    expect(SessionPolicy.freshSandbox().min_tier).toBe("local_process");
  });

  it("rejects invalid inputs at runtime", () => {
    expect(() => SessionPolicy.reuse("")).toThrow(TypeError);
    expect(() => SessionPolicy.reuse("s", { expectedFence: -1 })).toThrow(TypeError);
    expect(() => SessionPolicy.reuse("s", { onMissing: "retry" as never })).toThrow(/onMissing/);
    expect(() => SessionPolicy.freshSandbox({ minTier: "vm" as never })).toThrow(/minTier/);
    expect(() => SessionPolicy.freshSession({ workspaceMode: "tmpfs" as never })).toThrow(/workspaceMode/);
  });
});

describe("harness and taskRequest helpers", () => {
  it("validates harness strings", () => {
    for (const h of ["acp_v1", "codex", "claude_code", "open_code", "goose", "custom:echo"]) {
      expect(validateHarness(h)).toBe(h);
    }
    for (const bad of ["", "custom:", "claude"]) expect(() => validateHarness(bad)).toThrow(TypeError);
    expect(customHarness(" echo ")).toBe("custom:echo");
    expect(() => customHarness(" ")).toThrow(TypeError);
  });

  it("drops undefined fields and validates enums", () => {
    const req = taskRequest("codex", "go", {
      policy: SessionPolicy.freshSession(),
      fallback_harnesses: ["open_code"],
      payer: "byok_api",
      min_tier: "container",
      budget_micro_usd: 250_000,
      multi_tenant: true,
    });
    expect(req).toEqual({
      harness: "codex",
      prompt: "go",
      policy: { mode: "fresh_session", reuse_warm_sandbox: true, workspace_mode: "clean_scratch" },
      fallback_harnesses: ["open_code"],
      payer: "byok_api",
      min_tier: "container",
      budget_micro_usd: 250_000,
      multi_tenant: true,
    });
    expect(() => taskRequest("codex", "x", { payer: "free" as never })).toThrow(/payer/);
    expect(() => taskRequest("codex", "x", { fallback_harnesses: ["nope" as never] })).toThrow(/harness/);
  });
});

describe("SseParser", () => {
  it("handles chunk splits, CRLF/CR endings, comments, multi-line data and ids", () => {
    const p = new SseParser();
    const out = [
      ...p.push(": hi\r\nretry: 900\r\nid: 7\r\nevent: x\r\ndata: a"),
      ...p.push("b\r"),
      ...p.push("\ndata: c\r\n\r\ndata:solo\r\r"),
      ...p.push("event: no-data\n\ndata: trailing"),
    ];
    expect(out).toEqual([
      { event: "x", data: "ab\nc", id: "7", retry: 900 },
      { event: "message", data: "solo", id: "7" },
    ]);
  });
});

describe("SwarmClient HTTP/Protobuf", () => {
  it("submit sends bearer auth, binary Protobuf body and returns the 202 envelope", async () => {
    handler = (req, res) => {
      expect(req.method).toBe("POST");
      expect(req.url).toBe("/v1/tasks");
      pb(
        res,
        202,
        encodeSubmitResponse({ task_id: "tsk_1", events_url: "/v1/tasks/tsk_1/events", status_url: "/v1/tasks/tsk_1" }),
      );
    };
    const r = await client().submit(
      taskRequest("codex", "hi", { policy: SessionPolicy.reuse("ses_9", { expectedFence: 2 }) }),
    );
    expect(r.task_id).toBe("tsk_1");
    const rec = recorded[0]!;
    expect(rec.headers["authorization"]).toBe(`Bearer ${TOKEN}`);
    expect(rec.headers["content-type"]).toBe(PROTOBUF_CONTENT_TYPE);
    expect(rec.headers["accept"]).toBe(PROTOBUF_CONTENT_TYPE);
    expect(decodeTaskRequest(new Uint8Array(rec.body))).toEqual({
      harness: "codex",
      prompt: "hi",
      policy: { mode: "reuse_session", session_id: "ses_9", on_missing: "fail", expected_fence: 2 },
    });
  });

  it("run uses ?wait=true and resolves the Protobuf TaskResult", async () => {
    handler = (req, res) => {
      expect(req.url).toBe("/v1/tasks?wait=true");
      pb(res, 200, encodeTaskResult(result({ fence: 3 })));
    };
    const r = await client().run(
      taskRequest("custom:echo", "x", { policy: SessionPolicy.freshSandbox({ minTier: "container" }) }),
    );
    expect(r.output).toBe("hello");
    expect(r.fence).toBe(3);
    expect(decodeTaskRequest(new Uint8Array(recorded[0]!.body)).policy).toEqual({
      mode: "fresh_sandbox",
      min_tier: "container",
      teardown_on_complete: true,
    });
  });

  it("supports JSON wireFormat compatibility", async () => {
    handler = (req, res) => {
      expect(req.headers["content-type"]).toBe("application/json");
      expect(req.headers["accept"]).toBe("application/json");
      expect(JSON.parse(req.body.toString("utf8"))).toEqual({ harness: "codex", prompt: "hi" });
      json(res, 200, result({ harness: "codex" }));
    };
    const r = await client("json").run(taskRequest("codex", "hi"));
    expect(r.harness).toBe("codex");
  });

  it("maps Protobuf error envelopes to typed SwarmApiError", async () => {
    handler = (_req, res) => pb(res, 409, encodeApiError({ code: "STALE_FENCE", message: "expected 3, current 4" }));
    const err = await client()
      .run(taskRequest("codex", "x"))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SwarmApiError);
    const e = err as SwarmApiError;
    expect(e.code).toBe("STALE_FENCE");
    expect(e.status).toBe(409);
    expect(e.detail).toContain("expected 3");
    expect(e.retryable).toBe(false);
  });

  it("falls back to HTTP_<status> without an envelope and flags retryable codes", async () => {
    handler = (_req, res, n) => {
      if (n === 1) {
        res.writeHead(502, { "content-type": "text/plain" });
        res.end("bad gateway");
      } else {
        pb(res, 429, encodeApiError({ code: "RESOURCE_EXHAUSTED", message: "cooling down" }));
      }
    };
    const c = client();
    const e1 = (await c.poolStatus().catch((e: unknown) => e)) as SwarmApiError;
    expect([e1.code, e1.status, e1.detail]).toEqual(["HTTP_502", 502, "bad gateway"]);
    const e2 = (await c.submit(taskRequest("codex", "x")).catch((e: unknown) => e)) as SwarmApiError;
    expect(e2.retryable).toBe(true);
  });

  it("encodes ids and hits every session/task endpoint over Protobuf", async () => {
    handler = (req, res) => {
      if (req.url.endsWith("/capsule")) {
        pb(
          res,
          200,
          encodeSessionCapsule({
            version: 1,
            session_id: "ses/1",
            source_harness: "codex",
            fence: 2,
            exported_at_ms: 1,
            turns: [{ role: "user", content: "hi" }],
            summary: null,
            native_handle: null,
            workspace_ref: null,
            metadata: {},
          }),
        );
      } else if (req.method === "DELETE") {
        pb(res, 200, encodeCloseSessionResponse(true));
      } else if (req.url.startsWith("/v1/tasks/") && req.method === "GET") {
        pb(res, 200, encodeTaskStatusResponse({ task_id: "tsk_1", state: "running", result: null, error: null }));
      } else {
        pb(res, 200, encodeCancelResponse(req.url.startsWith("/v1/sessions")));
      }
    };
    const c = client();
    await expect(c.cancelSession("..")).rejects.toThrow(TypeError);
    await expect(c.cancelSession(".")).rejects.toThrow(TypeError);
    await expect(c.cancelSession("ses/1")).rejects.toThrow(TypeError);
    await expect(c.cancelSession("ses\\1")).rejects.toThrow(TypeError);
    expect(await c.cancelSession("ses 1")).toBe(true);
    expect(await c.cancelTask("tsk_1")).toBe(false);
    expect((await c.getTask("tsk_1")).state).toBe("running");
    expect((await c.exportCapsule("ses 1")).turns).toHaveLength(1);
    expect(await c.closeSession("ses 1")).toBe(true);
    expect(recorded.map((r) => `${r.method} ${r.url}`)).toEqual([
      "POST /v1/sessions/ses%201/cancel",
      "POST /v1/tasks/tsk_1/cancel",
      "GET /v1/tasks/tsk_1",
      "GET /v1/sessions/ses%201/capsule",
      "DELETE /v1/sessions/ses%201",
    ]);
  });

  it("pool, quota, health and metrics", async () => {
    handler = (req, res) => {
      switch (req.url) {
        case "/v1/pool/status":
          return pb(
            res,
            200,
            encodePoolStatus({
              slots: [
                {
                  slot_id: "slot_0",
                  harness: "codex",
                  tier: "container",
                  state: "busy",
                  session_id: "ses_1",
                  tasks_served: 7,
                  dedicated: true,
                },
              ],
              queue_depth: 2,
              live_sessions: 1,
            }),
          );
        case "/v1/quota/status":
          return pb(
            res,
            200,
            encodeQuotaStatus({
              auth_slots: [
                {
                  slot_id: "a",
                  provider: "codex",
                  account: "team-1",
                  payer: "native_subscription",
                  used_pct: 87.5,
                  cooldown_until_ms: null,
                  reset_at_ms: 1_700_000_600_000,
                  in_flight: 1,
                  total_leases: 12,
                  exhaustions: 0,
                  healthy: true,
                },
              ],
              ledger: [
                {
                  scope: { tenant: "acme", payer: "managed_api" },
                  budget_micro_usd: 1_000_000,
                  remaining_micro_usd: 750_000,
                  reserved_micro_usd: 50_000,
                  spent_micro_usd: 200_000,
                  input_tokens: 10,
                  output_tokens: 20,
                  cached_input_tokens: 5,
                  tasks: 2,
                },
              ],
            }),
          );
        case "/healthz":
          expect(req.headers["authorization"]).toBeUndefined();
          return json(res, 200, { status: "ok", version: "0.2.0" });
        case "/metrics":
          res.writeHead(200, { "content-type": "text/plain; version=0.0.4" });
          return res.end("agent_swarm_tasks_total 3\n");
        default:
          return pb(res, 404, encodeApiError({ code: "NOT_FOUND", message: req.url }));
      }
    };
    const c = client();
    const pool = await c.poolStatus();
    expect(pool.slots[0]?.tasks_served).toBe(7);
    expect(pool.slots[0]?.dedicated).toBe(true);
    const quota = await c.quotaStatus();
    expect(quota.auth_slots[0]).toMatchObject({ provider: "codex", used_pct: 87.5, healthy: true });
    expect(quota.ledger[0]?.scope).toEqual({ tenant: "acme", payer: "managed_api" });
    expect(quota.ledger[0]?.remaining_micro_usd).toBe(750_000);
    expect(await c.metrics()).toContain("agent_swarm_tasks_total 3");
    const anon = new SwarmClient({ baseUrl });
    expect(await anon.health()).toEqual({ status: "ok", version: "0.2.0" });
  });
});

describe("SwarmClient.streamEvents", () => {
  it("yields length-delimited Protobuf events in order and stops at finished", async () => {
    handler = (req, res) => {
      expect(req.url).toBe("/v1/tasks/tsk_1/events?after_seq=0");
      expect(req.headers["accept"]).toContain(PROTOBUF_CONTENT_TYPE);
      pbStream(
        res,
        [
          ev(1, { type: "queued", position: 0 }),
          ev(2, { type: "routed", slot_id: "slot_0", harness: "codex", tier: "local_process", policy: "fresh_session" }),
          ev(3, { type: "agent_message_chunk", text: "hel" }),
          ev(4, { type: "agent_message_chunk", text: "lo" }),
          ev(5, { type: "finished", status: "completed", error: null }),
        ],
        { end: false },
      );
    };
    const events: SwarmEvent[] = [];
    let text = "";
    for await (const e of client().streamEvents("tsk_1")) {
      events.push(e);
      if (e.type === "agent_message_chunk") text += e.text;
    }
    expect(events.map((e) => e.seq)).toEqual([1, 2, 3, 4, 5]);
    expect(text).toBe("hello");
    expect(events.at(-1)?.type).toBe("finished");
  });

  it("supports base64-Protobuf SSE and JSON SSE fallback", async () => {
    const sample = [
      ev(1, { type: "queued", position: 0 }),
      ev(2, { type: "agent_message_chunk", text: "hi-pb-sse" }),
      ev(3, { type: "finished", status: "completed", error: null }),
    ];
    handler = (_req, res, n) => {
      if (n === 1) sse(res, sample, { pb: true, preamble: ": keep-alive\n\n" });
      else sse(res, sample, { pb: false, preamble: ": keep-alive\n\n" });
    };
    const pbEvents: SwarmEvent[] = [];
    for await (const e of client().streamEvents("tsk_1")) pbEvents.push(e);
    expect(pbEvents[1]?.type === "agent_message_chunk" && pbEvents[1].text).toBe("hi-pb-sse");

    const jsonEvents: SwarmEvent[] = [];
    for await (const e of client("json").streamEvents("tsk_1")) jsonEvents.push(e);
    expect(jsonEvents.map((e) => e.seq)).toEqual([1, 2, 3]);
  });

  it("resumes after a drop with after_seq and Last-Event-ID, without duplicates", async () => {
    handler = (req, res, n) => {
      if (n === 1) {
        pbStream(res, [ev(1, { type: "queued", position: 0 }), ev(2, { type: "agent_message_chunk", text: "a" })]);
      } else {
        expect(req.url).toBe("/v1/tasks/tsk_1/events?after_seq=2");
        expect(req.headers["last-event-id"]).toBe("2");
        pbStream(res, [
          ev(2, { type: "agent_message_chunk", text: "a" }),
          ev(3, { type: "agent_message_chunk", text: "b" }),
          ev(4, { type: "finished", status: "completed", error: null }),
        ]);
      }
    };
    const seqs: number[] = [];
    for await (const e of client().streamEvents("tsk_1", { reconnectDelayMs: 0 })) seqs.push(e.seq);
    expect(seqs).toEqual([1, 2, 3, 4]);
    expect(recorded).toHaveLength(2);
  });

  it("afterSeq skips already-seen events", async () => {
    handler = (req, res) => {
      expect(req.url).toBe("/v1/tasks/tsk_1/events?after_seq=2");
      pbStream(res, [
        ev(1, { type: "queued", position: 0 }),
        ev(2, { type: "heartbeat" }),
        ev(3, { type: "finished", status: "failed", error: "boom" }),
      ]);
    };
    const got: SwarmEvent[] = [];
    for await (const e of client().streamEvents("tsk_1", { afterSeq: 2 })) got.push(e);
    expect(got).toHaveLength(1);
    const last = got[0]!;
    expect(last.type === "finished" && last.error).toBe("boom");
  });

  it("throws SwarmStreamError when the stream ends early and reconnect is off", async () => {
    handler = (_req, res) => pbStream(res, [ev(1, { type: "queued", position: 0 })]);
    const seen: number[] = [];
    const err = await (async () => {
      for await (const e of client().streamEvents("tsk_1", { reconnect: false })) seen.push(e.seq);
    })().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SwarmStreamError);
    expect((err as SwarmStreamError).lastSeq).toBe(1);
    expect(seen).toEqual([1]);
  });

  it("gives up after maxReconnects without progress", async () => {
    handler = (_req, res) => sse(res, [], { preamble: ": idle\n\n" });
    const err = await (async () => {
      for await (const _ of client().streamEvents("tsk_1", { maxReconnects: 2, reconnectDelayMs: 0 })) {
        /* none */
      }
    })().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SwarmStreamError);
    expect(recorded).toHaveLength(3);
  });

  it("surfaces API errors (unknown task) without retrying", async () => {
    handler = (_req, res) => pb(res, 404, encodeApiError({ code: "TASK_NOT_FOUND", message: "task `tsk_missing` not found" }));
    const err = await (async () => {
      for await (const _ of client().streamEvents("tsk_missing")) {
        /* none */
      }
    })().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SwarmApiError);
    expect((err as SwarmApiError).code).toBe("TASK_NOT_FOUND");
    expect((err as SwarmApiError).status).toBe(404);
    expect(recorded).toHaveLength(1);
  });

  it("honours a caller AbortSignal", async () => {
    handler = (_req, res) => pbStream(res, [ev(1, { type: "queued", position: 0 })], { end: false });
    const ac = new AbortController();
    const err = await (async () => {
      for await (const e of client().streamEvents("tsk_1", { signal: ac.signal })) {
        if (e.seq === 1) ac.abort(new Error("stop"));
      }
    })().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(recorded).toHaveLength(1);
  });

  it("submits TaskRequest.mcp_servers over Protobuf and decodes TaskResult tool telemetry", async () => {
    const outRes = result({
      tool_calls_count: 3,
      tool_names: ["read_file", "platform_quote"],
      web_searches_count: 1,
    });
    handler = (_req, res) => pb(res, 200, encodeTaskResult(outRes));
    const got = await client().run(
      taskRequest("acp_v1", "check quote", {
        mcp_servers: [
          {
            name: "platform",
            transport: {
              type: "http",
              url: "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
              headers: { Authorization: "Bearer mcp-client-canary" },
            },
          },
        ],
      }),
    );
    expect(got.tool_calls_count).toBe(3);
    expect(got.tool_names).toEqual(["read_file", "platform_quote"]);
    expect(got.web_searches_count).toBe(1);
    const decodedReq = decodeTaskRequest(new Uint8Array(recorded[0]!.body));
    expect(decodedReq.mcp_servers).toEqual([
      {
        name: "platform",
        transport: {
          type: "http",
          url: "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
          headers: { Authorization: "Bearer mcp-client-canary" },
        },
      },
    ]);
  });
});
