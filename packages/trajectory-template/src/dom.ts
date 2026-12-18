import {
  filterTrajectoryEntries,
  isLongText,
  normalizeTrajectory,
  paginateTrajectoryEntries,
  previewText,
  sanitizeTrajectory,
  type TrajectoryDocument,
  type TrajectoryEntry,
  type TrajectoryFilter,
} from "./model.js";

export interface MountTrajectoryOptions {
  /** Optional host-supplied secret/PII sanitizer applied to all rendered text. */
  sanitizeText?: (text: string) => string;
  /** Compact inline embed mode (e.g. inside drawers or cards). */
  inline?: boolean;
  /** Accessible region label. */
  ariaLabel?: string;
  /** Number of entries shown per page (default 80 for smooth INP). */
  pageSize?: number;
  /** Initial active filter tab. */
  initialFilter?: TrajectoryFilter;
  /** Optional extra CSS class added to the root `.swarm-traj` element. */
  className?: string;
}

export interface MountedTrajectoryHandle {
  update(nextInput: unknown): void;
  destroy(): void;
}

const FILTERS: ReadonlyArray<{ id: TrajectoryFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "thought", label: "Thinking" },
  { id: "tools", label: "Tools" },
  { id: "message", label: "Messages" },
  { id: "lifecycle", label: "Lifecycle" },
  { id: "error", label: "Errors" },
];

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const SAFE_STATUS_CLASSES = new Set(["pending", "running", "in_progress", "completed", "failed", "cancelled", "warn"]);

function safeStatusClass(status: string): string {
  const norm = status.trim().toLowerCase();
  return SAFE_STATUS_CLASSES.has(norm) ? norm : "unknown";
}

function formatTs(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "";
  try {
    return new Date(tsMs).toISOString();
  } catch {
    return "";
  }
}

function formatIsoTime(iso: string): string {
  const tIdx = iso.indexOf("T");
  return tIdx >= 0 ? `${iso.slice(tIdx + 1, tIdx + 9)}Z` : iso;
}

function renderEntryItem(entry: TrajectoryEntry): HTMLLIElement {
  const li = el("li", `swarm-traj__item swarm-traj__item--${entry.kind}`);
  const head = el("div", "swarm-traj__item-head");
  head.appendChild(el("span", "swarm-traj__seq", `#${entry.seq}`));

  const badgeText =
    entry.kind === "tool_call"
      ? entry.tool_kind || "tool"
      : entry.kind === "lifecycle"
        ? entry.event
        : entry.kind === "log"
          ? `log:${entry.level}`
          : entry.kind;
  head.appendChild(el("span", `swarm-traj__badge swarm-traj__badge--${entry.kind}`, badgeText));

  if (entry.kind === "tool_call") {
    head.appendChild(el("span", "swarm-traj__title", entry.title));
    head.appendChild(el("span", `swarm-traj__status swarm-traj__status--${safeStatusClass(entry.status)}`, entry.status));
    if (entry.permission) {
      head.appendChild(el("span", "swarm-traj__perm", entry.permission.decision));
    }
  } else if (entry.kind === "log" && entry.is_gap_warning) {
    head.appendChild(el("span", "swarm-traj__status swarm-traj__status--warn", "buffer gap"));
  }

  const iso = formatTs(entry.ts_ms);
  if (iso) {
    const timeEl = el("time", "swarm-traj__time", formatIsoTime(iso));
    timeEl.dateTime = iso;
    head.appendChild(timeEl);
  }
  li.appendChild(head);

  const bodyText =
    entry.kind === "thought" || entry.kind === "message"
      ? entry.text
      : entry.kind === "tool_call"
        ? [entry.target, entry.output_full ?? entry.output_preview].filter(Boolean).join("\n")
        : entry.kind === "lifecycle"
          ? entry.detail
          : entry.message;

  if (bodyText) {
    if (isLongText(bodyText)) {
      const details = el("details", "swarm-traj__details");
      const summary = el("summary", "swarm-traj__summary-toggle", previewText(bodyText, 240));
      const pre = el("pre", "swarm-traj__code", bodyText);
      details.appendChild(summary);
      details.appendChild(pre);
      li.appendChild(details);
    } else if (entry.kind === "tool_call" || entry.kind === "error") {
      li.appendChild(el("pre", "swarm-traj__code", bodyText));
    } else {
      li.appendChild(el("p", "swarm-traj__text", bodyText));
    }
  }
  return li;
}

/**
 * Mount a CSP-safe, Light-DOM trajectory viewer strictly using `document.createElement`,
 * `textContent`, and `addEventListener` (zero `innerHTML`, zero inline handlers, zero iframes).
 */
export function mountTrajectoryTemplate(
  container: HTMLElement,
  input: unknown,
  options: MountTrajectoryOptions = {},
): MountedTrajectoryHandle {
  const pageSize = Math.max(1, options.pageSize ?? 80);
  let activeFilter: TrajectoryFilter = options.initialFilter ?? "all";
  let visibleCount = pageSize;
  let searchQuery = "";
  let destroyed = false;
  let searchTimer: ReturnType<typeof setTimeout> | undefined;
  let doc: TrajectoryDocument = normalizeTrajectory(input);
  if (options.sanitizeText) doc = sanitizeTrajectory(doc, options.sanitizeText);

  const root = el(
    "section",
    ["swarm-traj", options.inline ? "swarm-traj--inline" : "", options.className ?? ""]
      .filter(Boolean)
      .join(" "),
  );
  root.setAttribute("role", "region");
  root.setAttribute("aria-label", options.ariaLabel ?? "Agent run trajectory");

  const header = el("div", "swarm-traj__header");
  const meta = el("div", "swarm-traj__meta");
  meta.setAttribute("aria-live", "polite");
  header.appendChild(meta);

  const controls = el("div", "swarm-traj__controls");
  const filterGroup = el("div", "swarm-traj__filters");
  const filterButtons = new Map<TrajectoryFilter, HTMLButtonElement>();
  const cleanups: Array<() => void> = [];
  for (const f of FILTERS) {
    const btn = el("button", "swarm-traj__chip", f.label);
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(activeFilter === f.id));
    const onClick = (): void => {
      if (destroyed) return;
      activeFilter = f.id;
      visibleCount = pageSize;
      for (const [id, b] of filterButtons) {
        b.setAttribute("aria-pressed", String(id === activeFilter));
      }
      renderBody();
    };
    btn.addEventListener("click", onClick);
    cleanups.push(() => btn.removeEventListener("click", onClick));
    filterButtons.set(f.id, btn);
    filterGroup.appendChild(btn);
  }
  controls.appendChild(filterGroup);

  const search = el("input", "swarm-traj__search");
  search.type = "search";
  search.placeholder = "Filter logs…";
  search.setAttribute("aria-label", "Filter trajectory entries");
  search.value = searchQuery;
  const onInput = (): void => {
    if (destroyed) return;
    searchQuery = search.value;
    visibleCount = pageSize;
    if (searchTimer !== undefined) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      searchTimer = undefined;
      if (!destroyed) renderBody();
    }, 100);
  };
  search.addEventListener("input", onInput);
  cleanups.push(() => search.removeEventListener("input", onInput));
  controls.appendChild(search);
  header.appendChild(controls);
  root.appendChild(header);

  const bodySlot = el("div", "swarm-traj__body");
  root.appendChild(bodySlot);

  const renderMeta = (): void => {
    meta.replaceChildren();
    meta.appendChild(el("span", "swarm-traj__status", doc.status));
    if (doc.task_id) meta.appendChild(el("code", "swarm-traj__id", doc.task_id));
    meta.appendChild(el("span", "swarm-traj__stat", `${doc.entries.length} entries`));
    if (doc.summary.tool_calls_count > 0) {
      meta.appendChild(el("span", "swarm-traj__stat", `${doc.summary.tool_calls_count} tools`));
    }
    if (doc.summary.has_buffer_gap) {
      meta.appendChild(el("span", "swarm-traj__badge swarm-traj__badge--warn", "Replay gap"));
    }
    if (doc.summary.truncated) {
      meta.appendChild(el("span", "swarm-traj__badge swarm-traj__badge--warn", "Truncated"));
    }
  };

  const renderBody = (): void => {
    bodySlot.replaceChildren();
    const filtered = filterTrajectoryEntries(doc.entries, activeFilter, searchQuery);
    const { visible, remaining, nextVisibleCount } = paginateTrajectoryEntries(filtered, visibleCount, pageSize);

    if (visible.length === 0) {
      bodySlot.appendChild(el("p", "swarm-traj__empty", "No matching trajectory entries."));
      return;
    }

    const list = el("ol", "swarm-traj__list");
    for (const entry of visible) {
      list.appendChild(renderEntryItem(entry));
    }
    bodySlot.appendChild(list);

    if (remaining > 0) {
      const moreBtn = el("button", "swarm-traj__more", `Show more (${remaining} remaining)`);
      moreBtn.type = "button";
      moreBtn.addEventListener("click", () => {
        if (destroyed) return;
        visibleCount = nextVisibleCount;
        renderBody();
      });
      bodySlot.appendChild(moreBtn);
    }
  };

  const render = (): void => {
    renderMeta();
    renderBody();
  };

  container.replaceChildren(root);
  render();

  return {
    update(nextInput: unknown): void {
      if (destroyed) return;
      let next = normalizeTrajectory(nextInput);
      if (options.sanitizeText) next = sanitizeTrajectory(next, options.sanitizeText);
      doc = next;
      render();
    },
    destroy(): void {
      if (destroyed) return;
      destroyed = true;
      if (searchTimer !== undefined) {
        clearTimeout(searchTimer);
        searchTimer = undefined;
      }
      for (const fn of cleanups) fn();
      cleanups.length = 0;
      root.replaceChildren();
      if (root.parentNode === container) {
        container.removeChild(root);
      }
    },
  };
}
