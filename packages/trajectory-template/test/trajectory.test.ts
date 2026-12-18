import { describe, expect, it } from "vitest";
import {
  TRAJECTORY_SCHEMA_VERSION,
  filterTrajectoryEntries,
  normalizeTrajectory,
  paginateTrajectoryEntries,
  sanitizeTrajectory,
} from "../src/index.js";

describe("@omnisolo/agent-swarm-trajectory", () => {
  it("normalizes raw SwarmEvent arrays and JSONL strings into canonical TrajectoryDocument", () => {
    const raw = [
      { seq: 1, task_id: "tsk_9", ts_ms: 1000, type: "agent_thought_chunk", text: "Hello " },
      { seq: 2, task_id: "tsk_9", ts_ms: 1001, type: "agent_thought_chunk", text: "world" },
      { seq: 3, task_id: "tsk_9", ts_ms: 1002, type: "heartbeat" },
      {
        seq: 4,
        task_id: "tsk_9",
        ts_ms: 1010,
        type: "tool_call",
        id: "tc_1",
        title: "web_search",
        status: "completed",
        kind: "search",
        target: "NVDA",
      },
      { seq: 5, task_id: "tsk_9", ts_ms: 1020, type: "log", level: "warn", message: "event_buffer_gap: skipped 2" },
    ];
    const doc = normalizeTrajectory(raw.map((e) => JSON.stringify(e)).join("\n"));
    expect(doc.schema_version).toBe(TRAJECTORY_SCHEMA_VERSION);
    expect(doc.entries).toHaveLength(3);
    expect(doc.entries[0]).toMatchObject({ kind: "thought", text: "Hello world" });
    expect(doc.entries[1]).toMatchObject({ kind: "tool_call", title: "web_search", tool_kind: "search" });
    expect(doc.summary.tool_calls_count).toBe(1);
    expect(doc.summary.web_searches_count).toBe(1);
    expect(doc.summary.has_buffer_gap).toBe(true);
  });

  it("filters, searches, paginates, and sanitizes compact host step arrays", () => {
    const doc = normalizeTrajectory([
      { seq: 1, kind: "tool_call", name: "get_quotes", status: "completed", detail: "token=sk-secret-123" },
      { seq: 2, kind: "error", detail: "Upstream 503" },
      { seq: 3, kind: "routed", detail: "slot_a" },
    ]);
    const clean = sanitizeTrajectory(doc, (s) => s.replace(/sk-secret-\d+/g, "[REDACTED]"));
    expect(filterTrajectoryEntries(clean.entries, "tools", "quotes")).toHaveLength(1);
    expect(JSON.stringify(clean)).not.toContain("sk-secret-123");
    expect(filterTrajectoryEntries(clean.entries, "error")).toHaveLength(1);
    const page = paginateTrajectoryEntries(clean.entries, 2, 2);
    expect(page.visible).toHaveLength(2);
    expect(page.remaining).toBe(1);
    expect(page.nextVisibleCount).toBe(3);
  });

  it("sanitizes all rendered metadata fields, handles circular lifecycle objects, and caps JSONL lines", () => {
    const circ: Record<string, unknown> = { type: "custom_ev", seq: 1 };
    circ.self = circ;
    const doc = normalizeTrajectory(
      [
        {
          seq: 1,
          kind: "tool_call",
          call_id: "cid-SECRET",
          name: "tool-SECRET",
          tool_kind: "tk-SECRET",
          status: "completed-SECRET",
          permission: { tool: "pt-SECRET", decision: "allow-SECRET", seq: 1 },
        },
        { seq: 2, kind: "log", level: "warn-SECRET", message: "m" },
        { seq: 3, kind: "error", code: "ERR-SECRET", message: "m" },
        circ,
      ],
      { task_id: "t-SECRET", session_id: "s-SECRET", status: "ok-SECRET" },
    );
    const clean = sanitizeTrajectory(doc, (s) => s.replaceAll("SECRET", "REDACTED"));
    expect(JSON.stringify(clean)).not.toContain("SECRET");
    const bigJsonl = Array.from({ length: 10_050 }, (_, i) => JSON.stringify({ kind: "log", seq: i, message: "x" })).join("\n");
    expect(normalizeTrajectory(bigJsonl).entries.length).toBeLessThanOrEqual(10_000);
  });
});
