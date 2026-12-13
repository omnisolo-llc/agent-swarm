//! Session lifecycle resilience engine.
//!
//! Pure, deterministic policies (time is always passed in as `now_ms`):
//!
//! * [`check_recovery_guards`] — four fail-closed pre-flight guards that block
//!   automatic failover/recovery for Arena pools, sessions awaiting a human,
//!   manually stopped turns, and low-quota / recently retried targets.
//! * [`plan_zero_loss_failover`] — picks a quota-failover target whose context
//!   window fits the whole conversation plus a safety margin.
//! * [`OverloadRetryPolicy`] / [`StallDetector`] — silent bounded overload
//!   retries and idle-while-working stall detection.
//! * [`CompactionPlanner`] / [`KeepAlivePolicy`] / [`RolloverPolicy`] — warm
//!   prompt-cache compaction with a non-shrinking loop breaker, opt-in idle
//!   cache keep-alive, and structured session rollover.

use agent_swarm_core::ModifiedFilesHandoffPacket;
use serde::{Deserialize, Serialize};

/// Default minimum spacing between automatic retries (3 minutes).
pub const DEFAULT_MIN_RETRY_COOLDOWN_MS: u64 = 180_000;
/// Minimum remaining quota percentage a recovery target must have.
pub const MIN_RECOVERY_TARGET_QUOTA_PCT: f64 = 10.0;
/// Default token headroom required above the estimated conversation size.
pub const DEFAULT_FAILOVER_SAFETY_MARGIN_TOKENS: u64 = 16_384;
const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;

/// Inputs for [`check_recovery_guards`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecoveryGuardContext {
    pub is_arena_pool: bool,
    pub awaiting_permission: bool,
    pub awaiting_question_answer: bool,
    pub turn_manually_stopped: bool,
    /// Remaining quota of the recovery target; `None` (unknown) fails closed.
    pub target_remaining_pct: Option<f64>,
    pub last_retry_at_ms: Option<u64>,
    pub min_retry_cooldown_ms: u64,
    pub now_ms: u64,
}

impl Default for RecoveryGuardContext {
    fn default() -> Self {
        Self {
            is_arena_pool: false,
            awaiting_permission: false,
            awaiting_question_answer: false,
            turn_manually_stopped: false,
            target_remaining_pct: None,
            last_retry_at_ms: None,
            min_retry_cooldown_ms: DEFAULT_MIN_RETRY_COOLDOWN_MS,
            now_ms: 0,
        }
    }
}

/// Reason automatic recovery was refused.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "guard", rename_all = "snake_case")]
pub enum RecoveryGuardRefusal {
    ArenaPool,
    AwaitingHumanPermission,
    AwaitingHumanAnswer,
    ManuallyStopped,
    TargetQuotaUnknown,
    TargetQuotaLow { remaining_pct: f64 },
    RetryCooldown { remaining_ms: u64 },
}

/// Evaluate all four pre-flight guards; returns every refusal that applies.
pub fn check_recovery_guards(ctx: &RecoveryGuardContext) -> Result<(), Vec<RecoveryGuardRefusal>> {
    let mut out = Vec::new();
    if ctx.is_arena_pool {
        out.push(RecoveryGuardRefusal::ArenaPool);
    }
    if ctx.awaiting_permission {
        out.push(RecoveryGuardRefusal::AwaitingHumanPermission);
    }
    if ctx.awaiting_question_answer {
        out.push(RecoveryGuardRefusal::AwaitingHumanAnswer);
    }
    if ctx.turn_manually_stopped {
        out.push(RecoveryGuardRefusal::ManuallyStopped);
    }
    match ctx.target_remaining_pct {
        Some(pct) if pct.is_finite() && pct >= MIN_RECOVERY_TARGET_QUOTA_PCT => {}
        Some(pct) if pct.is_finite() => out.push(RecoveryGuardRefusal::TargetQuotaLow { remaining_pct: pct }),
        _ => out.push(RecoveryGuardRefusal::TargetQuotaUnknown),
    }
    if let Some(last) = ctx.last_retry_at_ms {
        let elapsed = ctx.now_ms.saturating_sub(last);
        if elapsed < ctx.min_retry_cooldown_ms {
            out.push(RecoveryGuardRefusal::RetryCooldown { remaining_ms: ctx.min_retry_cooldown_ms - elapsed });
        }
    }
    if out.is_empty() { Ok(()) } else { Err(out) }
}

/// Candidate target for zero-loss quota failover.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FailoverTarget {
    pub pool_id: String,
    pub model_id: String,
    pub context_window_tokens: u64,
    pub remaining_pct: f64,
    pub is_arena_pool: bool,
}

/// Why a specific candidate was skipped.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum FailoverTargetRejection {
    Guards { refusals: Vec<RecoveryGuardRefusal> },
    ContextWindowTooSmall { context_window_tokens: u64, required_tokens: u64 },
}

/// Selected zero-loss failover plan. The full history and session capsule are
/// always carried; nothing is truncated or summarized.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ZeroLossFailoverPlan {
    pub session_id: String,
    pub target_pool_id: String,
    pub target_model_id: String,
    pub required_tokens: u64,
    pub headroom_tokens: u64,
    pub preserve_full_history: bool,
    pub carry_session_capsule: bool,
}

/// Failover refusal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum FailoverRefusal {
    /// Session-level guards (arena, human wait, manual stop, cooldown) blocked recovery.
    SessionGuards { refusals: Vec<RecoveryGuardRefusal> },
    /// No candidate passed both quota guards and the context-window check.
    NoEligibleTarget { rejections: Vec<(String, FailoverTargetRejection)> },
}

/// Plan a zero-loss failover. Candidates are tried in caller preference order;
/// the first one passing every guard with enough context window wins.
pub fn plan_zero_loss_failover(
    session_id: &str,
    guards: &RecoveryGuardContext,
    estimated_conversation_tokens: u64,
    safety_margin_tokens: u64,
    candidates: &[FailoverTarget],
) -> Result<ZeroLossFailoverPlan, FailoverRefusal> {
    // Session-level guards are evaluated with a healthy placeholder quota so
    // that only target-independent refusals surface here.
    let session_ctx = RecoveryGuardContext { target_remaining_pct: Some(100.0), ..guards.clone() };
    if let Err(refusals) = check_recovery_guards(&session_ctx) {
        return Err(FailoverRefusal::SessionGuards { refusals });
    }
    let required = estimated_conversation_tokens.saturating_add(safety_margin_tokens);
    let mut rejections = Vec::new();
    for c in candidates {
        let ctx = RecoveryGuardContext {
            is_arena_pool: c.is_arena_pool,
            target_remaining_pct: Some(c.remaining_pct),
            ..guards.clone()
        };
        if let Err(refusals) = check_recovery_guards(&ctx) {
            rejections.push((c.pool_id.clone(), FailoverTargetRejection::Guards { refusals }));
        } else if c.context_window_tokens < required {
            rejections.push((
                c.pool_id.clone(),
                FailoverTargetRejection::ContextWindowTooSmall {
                    context_window_tokens: c.context_window_tokens,
                    required_tokens: required,
                },
            ));
        } else {
            return Ok(ZeroLossFailoverPlan {
                session_id: session_id.to_owned(),
                target_pool_id: c.pool_id.clone(),
                target_model_id: c.model_id.clone(),
                required_tokens: required,
                headroom_tokens: c.context_window_tokens - estimated_conversation_tokens,
                preserve_full_history: true,
                carry_session_capsule: true,
            });
        }
    }
    Err(FailoverRefusal::NoEligibleTarget { rejections })
}

/// Silent bounded backoff for transient upstream overloads. Retries re-send
/// the same turn; no synthetic user message is ever injected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverloadRetryPolicy {
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    /// Total wall-clock budget measured from the first overload.
    pub total_budget_ms: u64,
    pub max_attempts: u32,
}

impl Default for OverloadRetryPolicy {
    fn default() -> Self {
        Self { base_delay_ms: 2_000, max_delay_ms: 15_000, total_budget_ms: 60_000, max_attempts: 8 }
    }
}

/// Decision from [`OverloadRetryPolicy::next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum OverloadRetryDecision {
    RetrySilently { attempt: u32, delay_ms: u64 },
    AttemptsExhausted,
    BudgetExhausted,
}

impl OverloadRetryPolicy {
    /// `attempts_made` retries already happened; `elapsed_ms` since the first overload.
    #[must_use]
    pub fn next(&self, attempts_made: u32, elapsed_ms: u64) -> OverloadRetryDecision {
        if attempts_made >= self.max_attempts {
            return OverloadRetryDecision::AttemptsExhausted;
        }
        let remaining = self.total_budget_ms.saturating_sub(elapsed_ms);
        if remaining == 0 {
            return OverloadRetryDecision::BudgetExhausted;
        }
        let exp = self.base_delay_ms.saturating_mul(1u64.checked_shl(attempts_made.min(32)).unwrap_or(u64::MAX));
        let delay_ms = exp.min(self.max_delay_ms).min(remaining);
        OverloadRetryDecision::RetrySilently { attempt: attempts_made + 1, delay_ms }
    }
}

/// Idle-while-working stall detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallDetector {
    pub threshold_ms: u64,
}

impl Default for StallDetector {
    fn default() -> Self {
        Self { threshold_ms: 20 * MINUTE_MS }
    }
}

/// Stall status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StallStatus {
    NotWorking,
    Active { idle_ms: u64 },
    Stalled { idle_ms: u64 },
}

impl StallDetector {
    #[must_use]
    pub fn evaluate(&self, is_working: bool, last_activity_ms: u64, now_ms: u64) -> StallStatus {
        if !is_working {
            return StallStatus::NotWorking;
        }
        let idle_ms = now_ms.saturating_sub(last_activity_ms);
        if idle_ms >= self.threshold_ms { StallStatus::Stalled { idle_ms } } else { StallStatus::Active { idle_ms } }
    }
}

/// Warm prompt-cache auto-compaction planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPlanner {
    pub idle_min_ms: u64,
    pub idle_max_ms: u64,
    pub min_total_tokens: u64,
    pub min_new_tokens: u64,
    /// A compaction shrinking less than this (basis points) counts as non-shrinking.
    pub min_shrink_bps: u32,
}

impl Default for CompactionPlanner {
    fn default() -> Self {
        Self {
            idle_min_ms: 180_000,
            idle_max_ms: 288_000,
            min_total_tokens: 250_000,
            min_new_tokens: 100_000,
            min_shrink_bps: 1_000,
        }
    }
}

/// Inputs for [`CompactionPlanner::evaluate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionInput {
    pub is_working: bool,
    pub idle_ms: u64,
    pub total_tokens: u64,
    pub new_tokens_since_last_compaction: u64,
    /// `(tokens_before, tokens_after)` of the previous compaction, if any.
    pub last_compaction: Option<(u64, u64)>,
}

/// Compaction decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionDecision {
    Compact,
    SkipWorking,
    SkipIdleTooShort,
    SkipCacheCold,
    SkipBelowTokenThreshold,
    /// The previous compaction did not shrink and too few new tokens arrived since.
    SkipNonShrinkingLoop,
}

impl CompactionPlanner {
    /// Whether a compaction from `before` to `after` shrank enough.
    #[must_use]
    pub fn shrank(&self, before: u64, after: u64) -> bool {
        before > 0
            && u128::from(before.saturating_sub(after)) * 10_000 >= u128::from(before) * u128::from(self.min_shrink_bps)
    }

    #[must_use]
    pub fn evaluate(&self, input: &CompactionInput) -> CompactionDecision {
        if input.is_working {
            return CompactionDecision::SkipWorking;
        }
        if input.idle_ms < self.idle_min_ms {
            return CompactionDecision::SkipIdleTooShort;
        }
        if input.idle_ms > self.idle_max_ms {
            return CompactionDecision::SkipCacheCold;
        }
        let new_hit = input.new_tokens_since_last_compaction >= self.min_new_tokens;
        if input.total_tokens < self.min_total_tokens && !new_hit {
            return CompactionDecision::SkipBelowTokenThreshold;
        }
        if let Some((before, after)) = input.last_compaction {
            if !self.shrank(before, after) && !new_hit {
                return CompactionDecision::SkipNonShrinkingLoop;
            }
        }
        CompactionDecision::Compact
    }
}

/// Opt-in idle prompt-cache keep-alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepAlivePolicy {
    pub enabled: bool,
    pub interval_ms: u64,
    pub max_attempts_per_idle: u32,
}

impl Default for KeepAlivePolicy {
    fn default() -> Self {
        Self { enabled: false, interval_ms: 4 * MINUTE_MS, max_attempts_per_idle: 12 }
    }
}

/// Session state relevant to keep-alive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepAliveInput {
    pub is_working: bool,
    pub needs_approval: bool,
    pub attached: bool,
    pub quota_blocked: bool,
    pub idle_since_ms: u64,
    pub last_ping_ms: Option<u64>,
    pub attempts_this_idle: u32,
    pub now_ms: u64,
}

/// Why keep-alive is paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepAlivePauseReason {
    Working,
    NeedsApproval,
    Attached,
    QuotaBlocked,
}

/// Keep-alive decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum KeepAliveDecision {
    Disabled,
    Paused { reason: KeepAlivePauseReason },
    Exhausted,
    NotDue { next_at_ms: u64 },
    PingNow,
}

impl KeepAlivePolicy {
    #[must_use]
    pub fn evaluate(&self, s: &KeepAliveInput) -> KeepAliveDecision {
        use KeepAlivePauseReason as R;
        if !self.enabled {
            return KeepAliveDecision::Disabled;
        }
        let pause = [(s.is_working, R::Working), (s.needs_approval, R::NeedsApproval), (s.attached, R::Attached)]
            .into_iter()
            .chain([(s.quota_blocked, R::QuotaBlocked)])
            .find(|(hit, _)| *hit);
        if let Some((_, reason)) = pause {
            return KeepAliveDecision::Paused { reason };
        }
        if s.attempts_this_idle >= self.max_attempts_per_idle {
            return KeepAliveDecision::Exhausted;
        }
        let anchor = s.last_ping_ms.map_or(s.idle_since_ms, |p| p.max(s.idle_since_ms));
        let next_at_ms = anchor.saturating_add(self.interval_ms);
        if s.now_ms >= next_at_ms { KeepAliveDecision::PingNow } else { KeepAliveDecision::NotDue { next_at_ms } }
    }
}

/// Structured session rollover policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloverPolicy {
    pub min_compactions: u32,
    pub max_age_ms: u64,
    pub snooze_ms: u64,
}

impl Default for RolloverPolicy {
    fn default() -> Self {
        Self { min_compactions: 3, max_age_ms: 7 * DAY_MS, snooze_ms: DAY_MS }
    }
}

/// What triggered a rollover offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloverTrigger {
    CompactionCount,
    SessionAge,
}

/// Rollover decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RolloverDecision {
    NotNeeded,
    DeferredWhileWorking,
    Snoozed { until_ms: u64 },
    Offer { trigger: RolloverTrigger },
}

/// Handoff metadata carried into the successor session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRolloverHandoff {
    pub source_session_id: String,
    pub trigger: RolloverTrigger,
    pub compaction_count: u32,
    pub session_age_ms: u64,
    pub modified_files: ModifiedFilesHandoffPacket,
    pub created_at_ms: u64,
}

impl RolloverPolicy {
    #[must_use]
    pub fn evaluate(
        &self,
        compaction_count: u32,
        created_at_ms: u64,
        snoozed_until_ms: Option<u64>,
        is_working: bool,
        now_ms: u64,
    ) -> RolloverDecision {
        let trigger = if compaction_count >= self.min_compactions {
            RolloverTrigger::CompactionCount
        } else if now_ms.saturating_sub(created_at_ms) >= self.max_age_ms {
            RolloverTrigger::SessionAge
        } else {
            return RolloverDecision::NotNeeded;
        };
        if let Some(until_ms) = snoozed_until_ms.filter(|u| now_ms < *u) {
            return RolloverDecision::Snoozed { until_ms };
        }
        if is_working {
            return RolloverDecision::DeferredWhileWorking;
        }
        RolloverDecision::Offer { trigger }
    }

    /// Snooze deadline when the user dismisses an offer at `now_ms`.
    #[must_use]
    pub fn snooze_until(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add(self.snooze_ms)
    }
}

/// Build rollover handoff metadata including the modified-files packet.
#[must_use]
pub fn build_session_rollover_handoff(
    source_session_id: &str,
    trigger: RolloverTrigger,
    compaction_count: u32,
    created_at_ms: u64,
    modified_files: ModifiedFilesHandoffPacket,
    now_ms: u64,
) -> SessionRolloverHandoff {
    SessionRolloverHandoff {
        source_session_id: source_session_id.to_owned(),
        trigger,
        compaction_count,
        session_age_ms: now_ms.saturating_sub(created_at_ms),
        modified_files,
        created_at_ms: now_ms,
    }
}

#[cfg(test)]
mod tests;
