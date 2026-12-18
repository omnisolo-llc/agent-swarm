export const TRAJECTORY_SCHEMA_VERSION = 1 as const;

export interface TrajectoryUsage {
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens: number;
  cost_micro_usd: number;
}

export interface PermissionOutcome {
  tool: string;
  decision: string;
  seq: number;
}

export interface TrajectorySummary {
  harness?: string;
  tier?: string;
  model?: string;
  usage?: TrajectoryUsage;
  tool_calls_count: number;
  tool_names: string[];
  web_searches_count: number;
  counts_by_kind: Record<string, number>;
  has_buffer_gap: boolean;
  truncated: boolean;
}

export type TrajectoryEntry =
  | { kind: "thought"; seq: number; ts_ms: number; text: string }
  | { kind: "message"; seq: number; ts_ms: number; text: string }
  | {
      kind: "tool_call";
      seq: number;
      ts_ms: number;
      call_id: string;
      title: string;
      status: string;
      tool_kind?: string;
      target?: string;
      permission?: PermissionOutcome;
      output_preview?: string;
      output_full?: string;
    }
  | { kind: "lifecycle"; seq: number; ts_ms: number; event: string; detail: string }
  | { kind: "log"; seq: number; ts_ms: number; level: string; message: string; is_gap_warning: boolean }
  | { kind: "error"; seq: number; ts_ms: number; code?: string; message: string };

export interface TrajectoryDocument {
  schema_version: 1;
  task_id: string;
  session_id?: string;
  run_label?: string;
  status: string;
  started_at_ms?: number;
  finished_at_ms?: number;
  summary: TrajectorySummary;
  entries: TrajectoryEntry[];
}

export type TrajectoryFilter = "all" | "thought" | "tools" | "message" | "lifecycle" | "error";

export interface TrajectoryInputMeta {
  task_id?: string;
  session_id?: string;
  run_label?: string;
  status?: string;
}

function asObj(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function asStr(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asNum(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function parseTsMs(obj: Record<string, unknown>): number {
  if (typeof obj.ts_ms === "number" && Number.isFinite(obj.ts_ms)) return obj.ts_ms;
  const iso = asStr(obj.ts_utc) || asStr(obj.timestamp_utc) || asStr(obj.timestamp);
  if (iso) {
    const parsed = Date.parse(iso);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

function buildSummary(entries: TrajectoryEntry[], partial?: Record<string, unknown>): TrajectorySummary {
  const counts: Record<string, number> = {};
  const toolNames: string[] = [];
  let toolCalls = 0;
  let webSearches = 0;
  let hasGap = Boolean(partial?.has_buffer_gap);

  for (const e of entries) {
    counts[e.kind] = (counts[e.kind] ?? 0) + 1;
    if (e.kind === "tool_call") {
      toolCalls += 1;
      const t = e.title.trim();
      if (t && !toolNames.includes(t) && toolNames.length < 64) toolNames.push(t);
      if (e.tool_kind === "search" || /web[_ ]search/i.test(t) || t.toLowerCase() === "search") {
        webSearches += 1;
      }
    } else if (e.kind === "log" && e.is_gap_warning) {
      hasGap = true;
    }
  }

  if (Array.isArray(partial?.tool_names)) {
    for (const item of partial.tool_names) {
      if (typeof item === "string" && item.trim() && !toolNames.includes(item.trim()) && toolNames.length < 64) {
        toolNames.push(item.trim());
      }
    }
  }

  const usageObj = asObj(partial?.usage);
  const usage: TrajectoryUsage | undefined = usageObj
    ? {
        input_tokens: asNum(usageObj.input_tokens),
        output_tokens: asNum(usageObj.output_tokens),
        cached_input_tokens: asNum(usageObj.cached_input_tokens),
        cost_micro_usd: asNum(usageObj.cost_micro_usd),
      }
    : undefined;

  return {
    ...(asStr(partial?.harness) ? { harness: asStr(partial?.harness) } : {}),
    ...(asStr(partial?.tier) ? { tier: asStr(partial?.tier) } : {}),
    ...(asStr(partial?.model) ? { model: asStr(partial?.model) } : {}),
    ...(usage ? { usage } : {}),
    tool_calls_count: Math.max(toolCalls, asNum(partial?.tool_calls_count)),
    tool_names: toolNames,
    web_searches_count: Math.max(webSearches, asNum(partial?.web_searches_count)),
    counts_by_kind: counts,
    has_buffer_gap: hasGap,
    truncated: Boolean(partial?.truncated),
  };
}

function normalizeEntry(raw: unknown, idx: number): TrajectoryEntry | null {
  const obj = asObj(raw);
  if (!obj) return null;
  const seq = asNum(obj.seq, asNum(obj.step, asNum(obj.index, idx + 1)));
  const ts_ms = parseTsMs(obj);

  // 1. Raw SwarmEvent frames (`type` discriminant)
  const evType = asStr(obj.type).toLowerCase();
  if (evType) {
    if (evType === "heartbeat" || evType === "usage_update") return null;
    if (evType === "agent_thought_chunk") {
      return { kind: "thought", seq, ts_ms, text: asStr(obj.text) };
    }
    if (evType === "agent_message_chunk") {
      return { kind: "message", seq, ts_ms, text: asStr(obj.text) };
    }
    if (evType === "tool_call") {
      return {
        kind: "tool_call",
        seq,
        ts_ms,
        call_id: asStr(obj.id, `tc_${seq}`),
        title: asStr(obj.title, "tool"),
        status: asStr(obj.status, "completed"),
        ...(asStr(obj.kind) ? { tool_kind: asStr(obj.kind) } : {}),
        ...(asStr(obj.target) ? { target: asStr(obj.target) } : {}),
      };
    }
    if (evType === "permission_decision") {
      return {
        kind: "lifecycle",
        seq,
        ts_ms,
        event: "permission_decision",
        detail: `${asStr(obj.tool, "tool")}: ${asStr(obj.decision, "unknown")}`,
      };
    }
    if (evType === "log") {
      const msg = asStr(obj.message);
      return {
        kind: "log",
        seq,
        ts_ms,
        level: asStr(obj.level, "info"),
        message: msg,
        is_gap_warning: msg.startsWith("event_buffer_gap:"),
      };
    }
    if (evType === "finished") {
      const err = asStr(obj.error);
      if (err) {
        return { kind: "error", seq, ts_ms, code: asStr(obj.status, "failed"), message: err };
      }
      return {
        kind: "lifecycle",
        seq,
        ts_ms,
        event: "finished",
        detail: `Task finished with status ${asStr(obj.status, "completed")}`,
      };
    }
    return {
      kind: "lifecycle",
      seq,
      ts_ms,
      event: evType,
      detail: asStr(obj.reason) || asStr(obj.policy) || asStr(obj.detail) || safeJsonStringify(obj),
    };
  }

  // 2. Canonical TrajectoryEntry or host compact step (`kind` / `role`)
  const kind = (asStr(obj.kind) || asStr(obj.role)).toLowerCase();
  const text = asStr(obj.text) || asStr(obj.content) || asStr(obj.detail) || asStr(obj.message);

  if (kind === "thought" || kind === "thinking" || kind === "reasoning") {
    return { kind: "thought", seq, ts_ms, text };
  }
  if (kind === "message" || kind === "assistant" || kind === "decision" || kind === "output") {
    return { kind: "message", seq, ts_ms, text };
  }
  if (
    kind === "tool_call" ||
    kind === "tool" ||
    kind === "tool_result" ||
    kind === "command" ||
    kind === "web_search" ||
    kind === "web_open" ||
    kind === "skill"
  ) {
    const title = asStr(obj.title) || asStr(obj.name) || asStr(obj.tool) || kind;
    const output = asStr(obj.output_full) || asStr(obj.output) || (kind === "tool_result" ? text : "");
    const preview = asStr(obj.output_preview) || (output ? previewText(output, 400) : "");
    const target = asStr(obj.target) || asStr(obj.query) || asStr(obj.url) || asStr(obj.args) || (kind !== "tool_result" ? asStr(obj.detail) : "");
    const toolKind = asStr(obj.tool_kind) || (kind === "web_search" ? "search" : kind === "command" ? "execute" : undefined);
    const permObj = asObj(obj.permission);
    return {
      kind: "tool_call",
      seq,
      ts_ms,
      call_id: asStr(obj.call_id, `tc_${seq}`),
      title,
      status: asStr(obj.status, "completed"),
      ...(toolKind ? { tool_kind: toolKind } : {}),
      ...(target ? { target } : {}),
      ...(permObj
        ? {
            permission: {
              tool: asStr(permObj.tool),
              decision: asStr(permObj.decision),
              seq: asNum(permObj.seq, seq),
            },
          }
        : {}),
      ...(preview ? { output_preview: preview } : {}),
      ...(output ? { output_full: output } : {}),
    };
  }
  if (kind === "error" || kind === "failed") {
    return {
      kind: "error",
      seq,
      ts_ms,
      ...(asStr(obj.code) ? { code: asStr(obj.code) } : {}),
      message: asStr(obj.message) || text || asStr(obj.title, "Error"),
    };
  }
  if (kind === "log") {
    const msg = asStr(obj.message) || text;
    return {
      kind: "log",
      seq,
      ts_ms,
      level: asStr(obj.level, "info"),
      message: msg,
      is_gap_warning: Boolean(obj.is_gap_warning) || msg.startsWith("event_buffer_gap:"),
    };
  }
  if (kind || asStr(obj.event) || asStr(obj.tool)) {
    if (asStr(obj.tool) && !kind) {
      return {
        kind: "tool_call",
        seq,
        ts_ms,
        call_id: `tc_${seq}`,
        title: asStr(obj.tool),
        status: asStr(obj.status, "completed"),
        ...(asStr(obj.detail) ? { target: asStr(obj.detail) } : {}),
      };
    }
    return {
      kind: "lifecycle",
      seq,
      ts_ms,
      event: asStr(obj.event) || kind || "event",
      detail: asStr(obj.detail) || asStr(obj.name) || text,
    };
  }
  return null;
}

function coalesceEntries(entries: TrajectoryEntry[]): TrajectoryEntry[] {
  const out: TrajectoryEntry[] = [];
  let prevLastSeq = -1;
  for (const e of entries) {
    const prev = out[out.length - 1];
    if (e.kind === "thought" && prev?.kind === "thought" && e.seq === prevLastSeq + 1) {
      prev.text += e.text;
      prevLastSeq = e.seq;
      continue;
    }
    if (e.kind === "message" && prev?.kind === "message" && e.seq === prevLastSeq + 1) {
      prev.text += e.text;
      prevLastSeq = e.seq;
      continue;
    }
    out.push({ ...e });
    prevLastSeq = e.seq;
  }
  return out;
}

/**
 * Normalize a canonical `TrajectoryDocument`, raw `SwarmEvent[]`, JSON/JSONL string,
 * or host step array (`[{seq, kind, name, status, detail}]` / conversation turns)
 * into a canonical `TrajectoryDocument`.
 */
export function normalizeTrajectory(input: unknown, meta: TrajectoryInputMeta = {}): TrajectoryDocument {
  let value = input;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      value = [];
    } else {
      try {
        value = JSON.parse(trimmed);
      } catch {
        // Parse as JSONL
        value = trimmed
          .split(/\r?\n/, 10_001)
          .slice(0, 10_000)
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            try {
              return JSON.parse(line);
            } catch {
              return { kind: "log", level: "info", message: line };
            }
          });
      }
    }
  }

  const obj = asObj(value);
  if (obj && Array.isArray(obj.entries)) {
    const entries = obj.entries
      .map((item, i) => normalizeEntry(item, i))
      .filter((e): e is TrajectoryEntry => e !== null);
    return {
      schema_version: TRAJECTORY_SCHEMA_VERSION,
      task_id: asStr(obj.task_id) || meta.task_id || "",
      ...(asStr(obj.session_id) || meta.session_id ? { session_id: asStr(obj.session_id) || meta.session_id } : {}),
      ...(asStr(obj.run_label) || meta.run_label ? { run_label: asStr(obj.run_label) || meta.run_label } : {}),
      status: asStr(obj.status) || meta.status || "completed",
      ...(typeof obj.started_at_ms === "number" ? { started_at_ms: obj.started_at_ms } : {}),
      ...(typeof obj.finished_at_ms === "number" ? { finished_at_ms: obj.finished_at_ms } : {}),
      summary: buildSummary(entries, asObj(obj.summary) ?? undefined),
      entries,
    };
  }

  const rawList = Array.isArray(value)
    ? value
    : obj && Array.isArray(obj.steps)
      ? obj.steps
      : obj && Array.isArray(obj.turns)
        ? obj.turns
        : [];
  const entries = coalesceEntries(
    rawList.map((item, i) => normalizeEntry(item, i)).filter((e): e is TrajectoryEntry => e !== null),
  );
  const firstTs = entries.find((e) => e.ts_ms > 0)?.ts_ms;
  const lastTs = [...entries].reverse().find((e) => e.ts_ms > 0)?.ts_ms;
  return {
    schema_version: TRAJECTORY_SCHEMA_VERSION,
    task_id: asStr(obj?.task_id) || asStr(obj?.run_id) || meta.task_id || "",
    ...(asStr(obj?.session_id) || meta.session_id ? { session_id: asStr(obj?.session_id) || meta.session_id } : {}),
    ...(meta.run_label ? { run_label: meta.run_label } : {}),
    status: asStr(obj?.status) || meta.status || "completed",
    ...(firstTs !== undefined ? { started_at_ms: firstTs } : {}),
    ...(lastTs !== undefined ? { finished_at_ms: lastTs } : {}),
    summary: buildSummary(entries),
    entries,
  };
}

export function filterTrajectoryEntries(
  entries: readonly TrajectoryEntry[],
  filter: TrajectoryFilter,
  query = "",
): TrajectoryEntry[] {
  const q = query.trim().toLowerCase();
  return entries.filter((e) => {
    const matchKind =
      filter === "all" ||
      (filter === "thought" && e.kind === "thought") ||
      (filter === "tools" && e.kind === "tool_call") ||
      (filter === "message" && e.kind === "message") ||
      (filter === "lifecycle" && (e.kind === "lifecycle" || e.kind === "log")) ||
      (filter === "error" && (e.kind === "error" || (e.kind === "log" && e.level === "error") || (e.kind === "tool_call" && e.status === "failed")));
    if (!matchKind) return false;
    if (!q) return true;
    const hay =
      e.kind === "thought" || e.kind === "message"
        ? e.text
        : e.kind === "tool_call"
          ? `${e.title} ${e.target ?? ""} ${e.status} ${e.output_preview ?? ""}`
          : e.kind === "lifecycle"
            ? `${e.event} ${e.detail}`
            : e.message;
    return hay.toLowerCase().includes(q);
  });
}

export function paginateTrajectoryEntries(
  entries: readonly TrajectoryEntry[],
  visibleCount: number,
  pageSize = 80,
): { visible: TrajectoryEntry[]; remaining: number; nextVisibleCount: number } {
  const cap = Math.max(0, Math.floor(visibleCount));
  const step = Math.max(1, Math.floor(pageSize));
  const visible = entries.slice(0, cap);
  const remaining = Math.max(0, entries.length - visible.length);
  return { visible, remaining, nextVisibleCount: visible.length + Math.min(remaining, step) };
}

export function isLongText(text: string, threshold = 420): boolean {
  return text.length > threshold || text.split("\n").length > 8;
}

export function previewText(text: string, maxChars = 400): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(0, maxChars - 1))}…`;
}

function safeJsonStringify(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "[unserializable]";
  }
}

export function sanitizeTrajectory(
  doc: TrajectoryDocument,
  sanitizeFn: (text: string) => string,
): TrajectoryDocument {
  const summary = {
    ...doc.summary,
    ...(doc.summary.tool_names ? { tool_names: doc.summary.tool_names.map((n) => sanitizeFn(n)) } : {}),
    ...(doc.summary.harness ? { harness: sanitizeFn(doc.summary.harness) } : {}),
    ...(doc.summary.tier ? { tier: sanitizeFn(doc.summary.tier) } : {}),
    ...(doc.summary.model ? { model: sanitizeFn(doc.summary.model) } : {}),
  };
  return {
    ...doc,
    task_id: sanitizeFn(doc.task_id),
    ...(doc.session_id ? { session_id: sanitizeFn(doc.session_id) } : {}),
    ...(doc.run_label ? { run_label: sanitizeFn(doc.run_label) } : {}),
    status: sanitizeFn(doc.status),
    summary,
    entries: doc.entries.map((e) => {
      switch (e.kind) {
        case "thought":
          return { ...e, text: sanitizeFn(e.text) };
        case "message":
          return { ...e, text: sanitizeFn(e.text) };
        case "tool_call":
          return {
            ...e,
            call_id: sanitizeFn(e.call_id),
            title: sanitizeFn(e.title),
            status: sanitizeFn(e.status),
            ...(e.tool_kind ? { tool_kind: sanitizeFn(e.tool_kind) } : {}),
            ...(e.target ? { target: sanitizeFn(e.target) } : {}),
            ...(e.permission
              ? {
                  permission: {
                    ...e.permission,
                    tool: sanitizeFn(e.permission.tool),
                    decision: sanitizeFn(e.permission.decision),
                  },
                }
              : {}),
            ...(e.output_preview ? { output_preview: sanitizeFn(e.output_preview) } : {}),
            ...(e.output_full ? { output_full: sanitizeFn(e.output_full) } : {}),
          };
        case "lifecycle":
          return { ...e, event: sanitizeFn(e.event), detail: sanitizeFn(e.detail) };
        case "log":
          return { ...e, level: sanitizeFn(e.level), message: sanitizeFn(e.message) };
        case "error":
          return {
            ...e,
            ...(e.code ? { code: sanitizeFn(e.code) } : {}),
            message: sanitizeFn(e.message),
          };
      }
    }),
  };
}
