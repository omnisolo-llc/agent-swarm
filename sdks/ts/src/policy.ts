import {
  HARNESS_KINDS,
  ISOLATION_MODES,
  ON_MISSING,
  PAYER_MODES,
  SANDBOX_TIERS,
  WORKSPACE_MODES,
  type FreshSandboxPolicy,
  type FreshSessionPolicy,
  type HarnessKind,
  type OnMissing,
  type ReuseSessionPolicy,
  type SandboxTier,
  type SessionPolicyJson,
  type TaskRequest,
  type WorkspaceIsolation,
} from "./types.js";

function check<T extends string>(value: string, allowed: readonly T[], what: string): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new TypeError(`invalid ${what} ${JSON.stringify(value)}; expected one of ${allowed.join(", ")}`);
  }
  return value as T;
}

export interface ReuseOptions {
  /** `TaskResult.fence` from the previous turn; a stale fence fails with `STALE_FENCE`. */
  expectedFence?: number;
  /** Recovery when the session is gone (default `fail`). */
  onMissing?: OnMissing;
}

export interface FreshSessionOptions {
  /** Reuse a warm slot after a deterministic HOME/TMPDIR wipe (default `true`). */
  reuseWarmSandbox?: boolean;
  /** Workspace provisioning (default `clean_scratch`). */
  workspaceMode?: WorkspaceIsolation;
}

export interface FreshSandboxOptions {
  /** Minimum isolation tier (default `local_process`). */
  minTier?: SandboxTier;
  /** Destroy the sandbox when the task finishes (default `true`). */
  teardownOnComplete?: boolean;
}

/**
 * Builders producing the exact snake_case `SessionPolicy` wire JSON.
 *
 * ```ts
 * SessionPolicy.reuse("ses_1", { onMissing: "import_capsule_to_fresh" });
 * SessionPolicy.freshSession({ workspaceMode: "ephemeral_worktree" });
 * SessionPolicy.freshSandbox({ minTier: "container" });
 * ```
 */
export const SessionPolicy = {
  /** Route to the exact same live session, preserving its context. */
  reuse(sessionId: string, opts: ReuseOptions = {}): ReuseSessionPolicy {
    if (!sessionId) throw new TypeError("sessionId must not be empty");
    const policy: ReuseSessionPolicy = {
      mode: "reuse_session",
      session_id: sessionId,
      on_missing: check(opts.onMissing ?? "fail", ON_MISSING, "onMissing"),
    };
    if (opts.expectedFence !== undefined) {
      if (!Number.isSafeInteger(opts.expectedFence) || opts.expectedFence < 0) {
        throw new TypeError("expectedFence must be a non-negative safe integer");
      }
      policy.expected_fence = opts.expectedFence;
    }
    return policy;
  },

  /** Start a new agent session with zero context bleed. */
  freshSession(opts: FreshSessionOptions = {}): FreshSessionPolicy {
    return {
      mode: "fresh_session",
      reuse_warm_sandbox: opts.reuseWarmSandbox ?? true,
      workspace_mode: check(opts.workspaceMode ?? "clean_scratch", WORKSPACE_MODES, "workspaceMode"),
    };
  },

  /** Create a dedicated cold sandbox of at least `minTier`. */
  freshSandbox(opts: FreshSandboxOptions = {}): FreshSandboxPolicy {
    return {
      mode: "fresh_sandbox",
      min_tier: check(opts.minTier ?? "local_process", SANDBOX_TIERS, "minTier"),
      teardown_on_complete: opts.teardownOnComplete ?? true,
    };
  },
} as const;

/** Wire string for an operator-configured custom harness. */
export function customHarness(name: string): HarnessKind {
  const trimmed = name.trim();
  if (!trimmed) throw new TypeError("custom harness name must not be empty");
  return `custom:${trimmed}`;
}

/** Validate a harness wire string. */
export function validateHarness(harness: string): HarnessKind {
  if ((HARNESS_KINDS as readonly string[]).includes(harness)) return harness as HarnessKind;
  if (harness.startsWith("custom:") && harness.length > "custom:".length) return harness as HarnessKind;
  throw new TypeError(
    `invalid harness ${JSON.stringify(harness)}; expected one of ${HARNESS_KINDS.join(", ")} or custom:<name>`,
  );
}

export type TaskRequestOptions = Omit<TaskRequest, "harness" | "prompt">;

const ALLOWED_TASK_OPTION_KEYS = new Set<string>([
  "task_id",
  "tenant_id",
  "fallback_harnesses",
  "policy",
  "multi_tenant",
  "min_tier",
  "required_capabilities",
  "priority",
  "model",
  "workspace",
  "env",
  "timeout_ms",
  "budget_micro_usd",
  "payer",
  "capsule",
  "metadata",
  "isolation_mode",
  "sandbox_tier",
  "mcp_servers",
]);

/** Build a validated `TaskRequest`, dropping `undefined` and unknown/prototype fields. */
export function taskRequest(harness: HarnessKind, prompt: string, opts: TaskRequestOptions = {}): TaskRequest {
  const req: TaskRequest = { harness: validateHarness(harness), prompt };
  for (const [key, value] of Object.entries(opts)) {
    if (value === undefined || !ALLOWED_TASK_OPTION_KEYS.has(key)) continue;
    Object.defineProperty(req, key, { value, enumerable: true, writable: true, configurable: true });
  }
  if (req.fallback_harnesses) req.fallback_harnesses = req.fallback_harnesses.map(validateHarness);
  if (req.payer !== undefined) check(req.payer, PAYER_MODES, "payer");
  if (req.min_tier != null) check(req.min_tier, SANDBOX_TIERS, "min_tier");
  if (req.isolation_mode != null) check(req.isolation_mode, ISOLATION_MODES, "isolation_mode");
  if (req.sandbox_tier != null) check(req.sandbox_tier, SANDBOX_TIERS, "sandbox_tier");
  return req;
}

export type { SessionPolicyJson };
/** The `SessionPolicy` wire type (same name as the builder object). */
export type SessionPolicy = SessionPolicyJson;
