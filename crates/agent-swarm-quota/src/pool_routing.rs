//! Capability-tier pool routing, pre-reset quota burst scoring, loopback sticky
//! prompt-prefix routing, and variant-filter reroll state machine.
//!
//! Pure, deterministic routing primitives with explicit wall-clock timestamps
//! so callers across desktop managers, gateways, and orchestrators share a
//! single implementation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

/// Quota reset cadence for a credential/model pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindowKind {
    FiveHourRolling,
    Weekly,
    Daily,
    PayAsYouGo,
}

/// Logical model capability tier used to separate frontier reasoning pools from
/// fast or UI-focused pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityTier {
    Frontier,
    UiDesign,
    Fast,
    StandardManual,
}

/// Requested reasoning effort level for a turn or model entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffortLevel {
    Low,
    Medium,
    High,
    Max,
}

/// Resolve the default reasoning effort, capping at `Medium` when quick mode is
/// active while preserving caller intent otherwise.
#[must_use]
pub fn default_reasoning_effort(quick_mode: bool, requested: ReasoningEffortLevel) -> ReasoningEffortLevel {
    if quick_mode {
        match requested {
            ReasoningEffortLevel::Low => ReasoningEffortLevel::Low,
            ReasoningEffortLevel::Medium | ReasoningEffortLevel::High | ReasoningEffortLevel::Max => {
                ReasoningEffortLevel::Medium
            }
        }
    } else {
        requested
    }
}

/// Session-level policy governing pool selection and tier downgrade rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionTierPolicy {
    /// Target capability tier.
    pub tier: CapabilityTier,
    /// Minimum remaining percentage required before considering a pool healthy.
    pub min_remaining_pct: f64,
    /// Whether falling back to another tier is permitted when `tier` is exhausted.
    pub allow_cross_tier_fallback: bool,
    /// Load-balancing strategy.
    pub strategy: PoolLoadBalanceStrategy,
}

impl Default for SessionTierPolicy {
    fn default() -> Self {
        Self {
            tier: CapabilityTier::Frontier,
            min_remaining_pct: 5.0,
            allow_cross_tier_fallback: false,
            strategy: PoolLoadBalanceStrategy::PreResetBurst,
        }
    }
}

/// Strategy for choosing among eligible [`QuotaPoolCandidate`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolLoadBalanceStrategy {
    /// Prefer pools with expiring quota windows (use-it-or-lose-it burst) and ample remaining quota.
    #[default]
    PreResetBurst,
    /// Prefer the pool with the highest remaining percentage.
    HighestRemaining,
    /// Prefer the lowest latency pool.
    LowestLatency,
    /// Prefer the lowest cost per million tokens.
    LowestCost,
    /// Prefer the fewest active sessions (least loaded).
    LeastActiveSessions,
    /// Prefer the primary pool while healthy, otherwise highest remaining.
    PrimaryFirst,
}

/// Quick-mode bias applied on top of pool selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickPriorityMode {
    /// Standard strategy behavior.
    #[default]
    Balanced,
    /// Favor lowest latency & highest tokens/sec.
    SpeedFirst,
    /// Favor lowest cost per million tokens.
    CostFirst,
}

/// Snapshot of a candidate pool evaluated by [`select_pool_at`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuotaPoolCandidate {
    /// Unique pool identifier.
    pub pool_id: String,
    /// Human-readable pool name.
    pub display_name: String,
    /// Capability tier served by this pool.
    pub tier: CapabilityTier,
    /// Quota window cadence.
    pub window_kind: QuotaWindowKind,
    /// Arena / evaluation-only pools are never picked for normal production routing.
    pub is_arena_pool: bool,
    /// Remaining quota percentage (`0.0..=100.0`).
    pub remaining_pct: f64,
    /// Minutes until the active quota window resets, if known.
    pub minutes_until_reset: Option<u32>,
    /// Current concurrent sessions pinned to this pool.
    pub active_sessions: u32,
    /// Whether congestion telemetry currently flags this pool.
    pub congested: bool,
    /// Recent median latency in milliseconds.
    pub latency_ms: u32,
    /// Recent output throughput in tokens/sec.
    pub tokens_per_sec: f64,
    /// Approximate cost in USD per 1M tokens.
    pub cost_per_m: f64,
    /// Whether this pool is the designated primary for its tier.
    pub is_primary: bool,
    /// Cooldown expiry timestamp (ms since Unix epoch), if cooling down.
    pub cooldown_until_epoch_ms: Option<u64>,
}

impl QuotaPoolCandidate {
    /// Return `true` when this pool is cooling down at `now_epoch_ms`.
    #[must_use]
    pub fn is_in_cooldown_at(&self, now_epoch_ms: Option<u64>) -> bool {
        match (self.cooldown_until_epoch_ms, now_epoch_ms) {
            (Some(until), Some(now)) => now < until,
            (Some(until), None) => until > 0,
            (None, _) => false,
        }
    }
}

/// Compute a pre-reset burst priority score favoring pools whose quota window
/// is about to reset (so unused allowance is consumed instead of wasted) while
/// penalizing congestion and active concurrency.
#[must_use]
pub fn pre_reset_burst_score(pool: &QuotaPoolCandidate) -> f64 {
    if pool.is_arena_pool || pool.remaining_pct <= 0.0 {
        return f64::NEG_INFINITY;
    }
    let remaining = pool.remaining_pct.clamp(0.0, 100.0);
    let urgency_bonus = match pool.minutes_until_reset {
        Some(mins) if mins <= 120 => {
            let fraction = (120.0 - f64::from(mins)) / 120.0;
            remaining * (0.5 + fraction)
        }
        Some(mins) if mins <= 240 => remaining * 0.25,
        _ => 0.0,
    };
    let congestion_penalty = if pool.congested { 40.0 } else { 0.0 };
    let load_penalty = f64::from(pool.active_sessions) * 2.5;
    remaining + urgency_bonus - congestion_penalty - load_penalty
}

/// Select the best pool without a wall-clock timestamp (any positive cooldown excludes a pool).
#[must_use]
pub fn select_pool<'a>(pools: &'a [QuotaPoolCandidate], policy: &SessionTierPolicy) -> Option<&'a QuotaPoolCandidate> {
    select_pool_with_quick_mode_at(pools, policy, QuickPriorityMode::Balanced, None)
}

/// Select the best pool at explicit `now_epoch_ms`.
#[must_use]
pub fn select_pool_at<'a>(
    pools: &'a [QuotaPoolCandidate],
    policy: &SessionTierPolicy,
    now_epoch_ms: u64,
) -> Option<&'a QuotaPoolCandidate> {
    select_pool_with_quick_mode_at(pools, policy, QuickPriorityMode::Balanced, Some(now_epoch_ms))
}

/// Select the best pool applying a [`QuickPriorityMode`] override.
#[must_use]
pub fn select_pool_with_quick_mode<'a>(
    pools: &'a [QuotaPoolCandidate],
    policy: &SessionTierPolicy,
    quick_mode: QuickPriorityMode,
) -> Option<&'a QuotaPoolCandidate> {
    select_pool_with_quick_mode_at(pools, policy, quick_mode, None)
}

/// Select the best eligible pool at explicit `now_epoch_ms` with [`QuickPriorityMode`].
#[must_use]
pub fn select_pool_with_quick_mode_at<'a>(
    pools: &'a [QuotaPoolCandidate],
    policy: &SessionTierPolicy,
    quick_mode: QuickPriorityMode,
    now_epoch_ms: Option<u64>,
) -> Option<&'a QuotaPoolCandidate> {
    let eligible = |require_tier: bool| -> Vec<&'a QuotaPoolCandidate> {
        pools
            .iter()
            .filter(|p| {
                !p.is_arena_pool
                    && (!require_tier || p.tier == policy.tier)
                    && p.remaining_pct >= policy.min_remaining_pct
                    && !p.is_in_cooldown_at(now_epoch_ms)
            })
            .collect()
    };

    let mut candidates = eligible(true);
    if candidates.is_empty() && policy.allow_cross_tier_fallback {
        candidates = eligible(false);
    }
    if candidates.is_empty() {
        return None;
    }

    let asc = |v: f64| if v.is_nan() { f64::INFINITY } else { v };
    let desc = |v: f64| if v.is_nan() { f64::NEG_INFINITY } else { v };
    match quick_mode {
        QuickPriorityMode::SpeedFirst => candidates.into_iter().min_by(|a, b| {
            a.congested
                .cmp(&b.congested)
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                .then_with(|| desc(b.tokens_per_sec).total_cmp(&desc(a.tokens_per_sec)))
                .then_with(|| a.pool_id.cmp(&b.pool_id))
        }),
        QuickPriorityMode::CostFirst => candidates.into_iter().min_by(|a, b| {
            a.congested
                .cmp(&b.congested)
                .then_with(|| asc(a.cost_per_m).total_cmp(&asc(b.cost_per_m)))
                .then_with(|| desc(b.remaining_pct).total_cmp(&desc(a.remaining_pct)))
                .then_with(|| a.pool_id.cmp(&b.pool_id))
        }),
        QuickPriorityMode::Balanced => match policy.strategy {
            PoolLoadBalanceStrategy::PreResetBurst => candidates.into_iter().max_by(|a, b| {
                desc(pre_reset_burst_score(a))
                    .total_cmp(&desc(pre_reset_burst_score(b)))
                    .then_with(|| b.pool_id.cmp(&a.pool_id))
            }),
            PoolLoadBalanceStrategy::HighestRemaining => candidates.into_iter().max_by(|a, b| {
                desc(a.remaining_pct)
                    .total_cmp(&desc(b.remaining_pct))
                    .then_with(|| b.congested.cmp(&a.congested))
                    .then_with(|| b.pool_id.cmp(&a.pool_id))
            }),
            PoolLoadBalanceStrategy::LowestLatency => candidates.into_iter().min_by(|a, b| {
                a.congested
                    .cmp(&b.congested)
                    .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                    .then_with(|| a.pool_id.cmp(&b.pool_id))
            }),
            PoolLoadBalanceStrategy::LowestCost => candidates.into_iter().min_by(|a, b| {
                a.congested
                    .cmp(&b.congested)
                    .then_with(|| asc(a.cost_per_m).total_cmp(&asc(b.cost_per_m)))
                    .then_with(|| a.pool_id.cmp(&b.pool_id))
            }),
            PoolLoadBalanceStrategy::LeastActiveSessions => candidates.into_iter().min_by(|a, b| {
                a.congested
                    .cmp(&b.congested)
                    .then_with(|| a.active_sessions.cmp(&b.active_sessions))
                    .then_with(|| desc(b.remaining_pct).total_cmp(&desc(a.remaining_pct)))
                    .then_with(|| a.pool_id.cmp(&b.pool_id))
            }),
            PoolLoadBalanceStrategy::PrimaryFirst => candidates.into_iter().max_by(|a, b| {
                a.is_primary
                    .cmp(&b.is_primary)
                    .then_with(|| b.congested.cmp(&a.congested))
                    .then_with(|| desc(a.remaining_pct).total_cmp(&desc(b.remaining_pct)))
                    .then_with(|| b.pool_id.cmp(&a.pool_id))
            }),
        },
    }
}

/// Compute the earliest epoch millisecond timestamp at which any pool in
/// `target_tier` is expected to reset or exit cooldown.
#[must_use]
pub fn schedule_auto_resume_on_reset(
    pools: &[QuotaPoolCandidate],
    target_tier: CapabilityTier,
    now_epoch_ms: u64,
) -> Option<u64> {
    pools
        .iter()
        .filter(|p| !p.is_arena_pool && p.tier == target_tier)
        .filter_map(|p| {
            let from_cooldown = p.cooldown_until_epoch_ms.filter(|&ts| ts > now_epoch_ms);
            let from_minutes =
                p.minutes_until_reset.map(|m| now_epoch_ms.saturating_add(u64::from(m).saturating_mul(60_000)));
            match (from_cooldown, from_minutes) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        })
        .min()
}

/// Validation error for [`LoopbackStickyGatewayConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum GatewayConfigError {
    /// Bind host must be an explicit loopback address (`127.0.0.1`, `::1`, or `localhost`).
    #[error("gateway bind host `{0}` is not loopback")]
    NonLoopbackHost(String),
    /// Port must be non-zero and unprivileged (`>= 1024`).
    #[error("gateway port {0} must be >= 1024")]
    InvalidPort(u16),
    /// Sticky TTL must be greater than zero.
    #[error("sticky_ttl_ms must be > 0")]
    InvalidTtl,
}

/// Fail-closed configuration for a local loopback prompt-prefix sticky gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopbackStickyGatewayConfig {
    /// Loopback bind host (`"127.0.0.1"`, `"::1"`, or `"localhost"`).
    pub bind_host: String,
    /// Unprivileged TCP port (`>= 1024`).
    pub port: u16,
    /// Sticky binding TTL in milliseconds.
    pub sticky_ttl_ms: u64,
    /// Maximum cached sticky bindings before oldest eviction.
    pub max_bindings: usize,
}

impl Default for LoopbackStickyGatewayConfig {
    fn default() -> Self {
        Self { bind_host: "127.0.0.1".to_owned(), port: 18789, sticky_ttl_ms: 30 * 60 * 1_000, max_bindings: 4_096 }
    }
}

impl LoopbackStickyGatewayConfig {
    /// Validate that the gateway binds strictly to loopback on an unprivileged port.
    pub fn validate(&self) -> Result<(), GatewayConfigError> {
        let host = self.bind_host.trim().trim_matches(['[', ']']);
        let is_loopback =
            host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err(GatewayConfigError::NonLoopbackHost(self.bind_host.clone()));
        }
        if self.port < 1024 {
            return Err(GatewayConfigError::InvalidPort(self.port));
        }
        if self.sticky_ttl_ms == 0 {
            return Err(GatewayConfigError::InvalidTtl);
        }
        Ok(())
    }

    /// Format the normalized loopback HTTP base URL.
    #[must_use]
    pub fn endpoint_base_url(&self) -> String {
        let host = self.bind_host.trim().trim_matches(['[', ']']);
        if host.contains(':') {
            format!("http://[{host}]:{}", self.port)
        } else {
            format!("http://{host}:{}", self.port)
        }
    }
}

/// Compute a deterministic SHA-256 hex digest over the leading `prefix_bytes`
/// of a system/conversation prompt for KV-cache sticky routing.
#[must_use]
pub fn compute_prompt_prefix_hash(prompt: &str, prefix_bytes: usize) -> String {
    let cap = prefix_bytes.max(1);
    let end = prompt
        .char_indices()
        .take_while(|(idx, _)| *idx < cap)
        .last()
        .map(|(idx, ch)| idx + ch.len_utf8())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(&prompt.as_bytes()[..end]);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Clone, Debug)]
struct StickyBinding {
    pool_id: String,
    expires_at_ms: u64,
    last_used_ms: u64,
}

/// Deterministic prompt-prefix sticky router keeping warm KV-cache hits pinned
/// to the same healthy pool until TTL expiry or pool exhaustion.
#[derive(Clone, Debug)]
pub struct LoopbackStickyRouter {
    config: LoopbackStickyGatewayConfig,
    bindings: HashMap<String, StickyBinding>,
}

impl LoopbackStickyRouter {
    /// Create a router after validating `config`.
    pub fn new(config: LoopbackStickyGatewayConfig) -> Result<Self, GatewayConfigError> {
        config.validate()?;
        Ok(Self { config, bindings: HashMap::new() })
    }

    /// Resolve a pool for `(prefix_hash, policy)` at `now_epoch_ms`, reusing
    /// the pinned pool if healthy and unexpired, or pinning a newly selected pool.
    pub fn route<'a>(
        &mut self,
        prefix_hash: &str,
        pools: &'a [QuotaPoolCandidate],
        policy: &SessionTierPolicy,
        now_epoch_ms: u64,
    ) -> Option<&'a QuotaPoolCandidate> {
        if let Some(binding) = self.bindings.get_mut(prefix_hash) {
            if now_epoch_ms < binding.expires_at_ms {
                if let Some(pool) = pools.iter().find(|p| {
                    p.pool_id == binding.pool_id
                        && !p.is_arena_pool
                        && (policy.allow_cross_tier_fallback || p.tier == policy.tier)
                        && p.remaining_pct >= policy.min_remaining_pct
                        && !p.is_in_cooldown_at(Some(now_epoch_ms))
                }) {
                    binding.last_used_ms = now_epoch_ms;
                    binding.expires_at_ms = now_epoch_ms.saturating_add(self.config.sticky_ttl_ms);
                    return Some(pool);
                }
            }
            self.bindings.remove(prefix_hash);
        }

        let picked = select_pool_at(pools, policy, now_epoch_ms)?;
        if self.bindings.len() >= self.config.max_bindings.max(1) {
            self.bindings.retain(|_, b| now_epoch_ms < b.expires_at_ms);
            if self.bindings.len() >= self.config.max_bindings.max(1) {
                if let Some(oldest) = self.bindings.iter().min_by_key(|(_, b)| b.last_used_ms).map(|(k, _)| k.clone()) {
                    self.bindings.remove(&oldest);
                }
            }
        }
        self.bindings.insert(
            prefix_hash.to_owned(),
            StickyBinding {
                pool_id: picked.pool_id.clone(),
                expires_at_ms: now_epoch_ms.saturating_add(self.config.sticky_ttl_ms),
                last_used_ms: now_epoch_ms,
            },
        );
        Some(picked)
    }

    /// Remove expired bindings as of `now_epoch_ms`.
    pub fn prune_expired(&mut self, now_epoch_ms: u64) {
        self.bindings.retain(|_, b| now_epoch_ms < b.expires_at_ms);
    }

    /// Number of active sticky bindings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Returns `true` when there are no active bindings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

/// Configuration for filtering landed A/B model variants.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantFilterConfig {
    /// Preferred variant identifiers (case-insensitive).
    pub preferred_variants: Vec<String>,
    /// Disliked/degraded variant identifiers that trigger pool switch or reroll.
    pub skipped_variants: Vec<String>,
    /// Whether to archive superseded threads when switching/rerolling.
    pub auto_archive_old_thread: bool,
}

/// Action produced by [`evaluate_variant_filter`] / [`advance_variant_state_machine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum VariantResolutionAction {
    /// Keep the current session/variant.
    KeepCurrent { landed_variant: String },
    /// Switch to a healthy sibling pool in the same tier.
    SwitchHealthyPoolInTier { landed_variant: String, target_pool_id: String, archive_old_thread: bool },
    /// Halt the current session and fork a fresh reroll attempt.
    HaltAndForkReRoll { landed_variant: String, archive_old_thread: bool },
}

/// Phase of a session tracked by the variant-filter state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VariantSessionPhase {
    Pending,
    HealthyRunning,
    ArenaReadOnly,
    SwitchedPool,
    HaltedForReRoll,
    ExhaustedRetriesKeepCurrent,
}

/// Mutable state for a session evaluated by [`advance_variant_state_machine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantSessionState {
    pub session_id: String,
    pub active_pool_id: String,
    pub landed_variant: String,
    pub preferred_matched: bool,
    pub is_arena_session: bool,
    pub halted: bool,
    pub reroll_count: u32,
    pub max_rerolls: u32,
    pub phase: VariantSessionPhase,
    pub forked_from_session_id: Option<String>,
    pub archived_thread_ids: Vec<String>,
}

/// Outcome returned by [`advance_variant_state_machine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantTransitionOutcome {
    pub state: VariantSessionState,
    pub action: VariantResolutionAction,
    pub spawned_fork_session_id: Option<String>,
}

/// Stateless evaluation of a landed variant against [`VariantFilterConfig`].
#[must_use]
pub fn evaluate_variant_filter(
    landed_variant: &str,
    active_pool_id: &str,
    session_tier: CapabilityTier,
    config: &VariantFilterConfig,
    pools: &[QuotaPoolCandidate],
    now_epoch_ms: u64,
) -> VariantResolutionAction {
    let normalized = landed_variant.trim().to_owned();
    let is_skipped = config.skipped_variants.iter().any(|s| s.trim().eq_ignore_ascii_case(&normalized));
    if !is_skipped {
        return VariantResolutionAction::KeepCurrent { landed_variant: normalized };
    }
    let fallback_pool = pools
        .iter()
        .filter(|p| {
            !p.is_arena_pool
                && p.pool_id != active_pool_id
                && p.tier == session_tier
                && p.remaining_pct >= 15.0
                && !p.congested
                && !p.is_in_cooldown_at(Some(now_epoch_ms))
        })
        .max_by(|a, b| pre_reset_burst_score(a).partial_cmp(&pre_reset_burst_score(b)).unwrap_or(Ordering::Equal));
    if let Some(healthy) = fallback_pool {
        VariantResolutionAction::SwitchHealthyPoolInTier {
            landed_variant: normalized,
            target_pool_id: healthy.pool_id.clone(),
            archive_old_thread: config.auto_archive_old_thread,
        }
    } else {
        VariantResolutionAction::HaltAndForkReRoll {
            landed_variant: normalized,
            archive_old_thread: config.auto_archive_old_thread,
        }
    }
}

/// Advance the variant-filter state machine for `state` upon observing `landed_variant`.
#[must_use]
pub fn advance_variant_state_machine(
    mut state: VariantSessionState,
    landed_variant: &str,
    session_tier: CapabilityTier,
    config: &VariantFilterConfig,
    pools: &[QuotaPoolCandidate],
    now_epoch_ms: u64,
) -> VariantTransitionOutcome {
    let normalized = landed_variant.trim().to_owned();
    state.landed_variant.clone_from(&normalized);
    state.preferred_matched =
        config.preferred_variants.iter().any(|pref| pref.trim().eq_ignore_ascii_case(&normalized));

    if state.is_arena_session {
        state.halted = false;
        state.phase = VariantSessionPhase::ArenaReadOnly;
        return VariantTransitionOutcome {
            state,
            action: VariantResolutionAction::KeepCurrent { landed_variant: normalized },
            spawned_fork_session_id: None,
        };
    }

    let is_skipped = config.skipped_variants.iter().any(|skip| skip.trim().eq_ignore_ascii_case(&normalized));

    if !is_skipped {
        state.halted = false;
        state.phase = VariantSessionPhase::HealthyRunning;
        return VariantTransitionOutcome {
            state,
            action: VariantResolutionAction::KeepCurrent { landed_variant: normalized },
            spawned_fork_session_id: None,
        };
    }

    let fallback_pool = pools
        .iter()
        .filter(|p| {
            !p.is_arena_pool
                && p.pool_id != state.active_pool_id
                && p.tier == session_tier
                && p.remaining_pct >= 15.0
                && !p.congested
                && !p.is_in_cooldown_at(Some(now_epoch_ms))
        })
        .max_by(|a, b| pre_reset_burst_score(a).partial_cmp(&pre_reset_burst_score(b)).unwrap_or(Ordering::Equal));

    if let Some(healthy_pool) = fallback_pool {
        state.halted = true;
        if config.auto_archive_old_thread && !state.archived_thread_ids.contains(&state.session_id) {
            state.archived_thread_ids.push(state.session_id.clone());
        }
        let target_pool_id = healthy_pool.pool_id.clone();
        state.active_pool_id.clone_from(&target_pool_id);
        state.phase = VariantSessionPhase::SwitchedPool;
        return VariantTransitionOutcome {
            state,
            action: VariantResolutionAction::SwitchHealthyPoolInTier {
                landed_variant: normalized,
                target_pool_id,
                archive_old_thread: config.auto_archive_old_thread,
            },
            spawned_fork_session_id: None,
        };
    }

    if state.reroll_count < state.max_rerolls {
        state.halted = true;
        state.reroll_count = state.reroll_count.saturating_add(1);
        let old_session_id = state.session_id.clone();
        if config.auto_archive_old_thread && !state.archived_thread_ids.contains(&old_session_id) {
            state.archived_thread_ids.push(old_session_id.clone());
        }
        let fork_id = format!("{old_session_id}-reroll-{}", state.reroll_count);
        state.forked_from_session_id = Some(old_session_id);
        state.session_id.clone_from(&fork_id);
        state.phase = VariantSessionPhase::HaltedForReRoll;
        return VariantTransitionOutcome {
            state,
            action: VariantResolutionAction::HaltAndForkReRoll {
                landed_variant: normalized,
                archive_old_thread: config.auto_archive_old_thread,
            },
            spawned_fork_session_id: Some(fork_id),
        };
    }

    state.halted = false;
    state.phase = VariantSessionPhase::ExhaustedRetriesKeepCurrent;
    VariantTransitionOutcome {
        state,
        action: VariantResolutionAction::KeepCurrent { landed_variant: normalized },
        spawned_fork_session_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(id: &str, tier: CapabilityTier, remaining_pct: f64, reset_mins: Option<u32>) -> QuotaPoolCandidate {
        QuotaPoolCandidate {
            pool_id: id.into(),
            display_name: id.into(),
            tier,
            window_kind: QuotaWindowKind::FiveHourRolling,
            is_arena_pool: false,
            remaining_pct,
            minutes_until_reset: reset_mins,
            active_sessions: 0,
            congested: false,
            latency_ms: 400,
            tokens_per_sec: 50.0,
            cost_per_m: 10.0,
            is_primary: false,
            cooldown_until_epoch_ms: None,
        }
    }

    #[test]
    fn pre_reset_burst_prefers_expiring_pool_and_skips_arena() {
        let mut arena = pool("arena", CapabilityTier::Frontier, 100.0, Some(30));
        arena.is_arena_pool = true;
        let expiring = pool("expiring", CapabilityTier::Frontier, 45.0, Some(60));
        let fresh = pool("fresh", CapabilityTier::Frontier, 55.0, Some(290));
        let pools = [arena, expiring, fresh];
        let chosen = select_pool_at(&pools, &SessionTierPolicy::default(), 1_000).unwrap();
        assert_eq!(chosen.pool_id, "expiring");
    }

    #[test]
    fn sticky_router_pins_prefix_and_rotates_on_cooldown() {
        let cfg = LoopbackStickyGatewayConfig::default();
        assert_eq!(cfg.endpoint_base_url(), "http://127.0.0.1:18789");
        let mut router = LoopbackStickyRouter::new(cfg).unwrap();
        let prefix = compute_prompt_prefix_hash("system: be concise", 128);

        let p1 = pool("p1", CapabilityTier::Frontier, 80.0, Some(60));
        let p2 = pool("p2", CapabilityTier::Frontier, 40.0, Some(240));
        let policy = SessionTierPolicy::default();
        assert_eq!(router.route(&prefix, &[p1.clone(), p2.clone()], &policy, 10_000).unwrap().pool_id, "p1");

        // p1 enters cooldown -> rotates to p2
        let mut p1_cd = p1;
        p1_cd.cooldown_until_epoch_ms = Some(50_000);
        assert_eq!(router.route(&prefix, &[p1_cd, p2.clone()], &policy, 20_000).unwrap().pool_id, "p2");

        // Changing requested tier without cross-tier fallback must NOT reuse wrong-tier sticky pin.
        let fast_pool = pool("p-fast", CapabilityTier::Fast, 90.0, Some(60));
        let fast_policy = SessionTierPolicy {
            tier: CapabilityTier::Fast,
            allow_cross_tier_fallback: false,
            ..SessionTierPolicy::default()
        };
        assert_eq!(router.route(&prefix, &[p2, fast_pool], &fast_policy, 25_000).unwrap().pool_id, "p-fast");

        // Rejects non-loopback gateway bind
        assert!(
            LoopbackStickyGatewayConfig { bind_host: "0.0.0.0".into(), ..LoopbackStickyGatewayConfig::default() }
                .validate()
                .is_err()
        );
    }

    #[test]
    fn variant_state_machine_switches_pool_and_forks_rerolls() {
        let cfg = VariantFilterConfig {
            preferred_variants: vec!["v-prime".into()],
            skipped_variants: vec!["v-degraded".into()],
            auto_archive_old_thread: true,
        };
        let state = VariantSessionState {
            session_id: "sess-1".into(),
            active_pool_id: "p1".into(),
            landed_variant: String::new(),
            preferred_matched: false,
            is_arena_session: false,
            halted: false,
            reroll_count: 0,
            max_rerolls: 1,
            phase: VariantSessionPhase::Pending,
            forked_from_session_id: None,
            archived_thread_ids: Vec::new(),
        };
        let p1 = pool("p1", CapabilityTier::Frontier, 90.0, None);
        let p2 = pool("p2", CapabilityTier::Frontier, 75.0, None);
        let out = advance_variant_state_machine(
            state.clone(),
            "v-degraded",
            CapabilityTier::Frontier,
            &cfg,
            &[p1.clone(), p2],
            1_000,
        );
        assert_eq!(out.state.phase, VariantSessionPhase::SwitchedPool);
        assert_eq!(out.state.active_pool_id, "p2");

        // No healthy sibling -> reroll fork
        let reroll = advance_variant_state_machine(state, "v-degraded", CapabilityTier::Frontier, &cfg, &[p1], 1_000);
        assert_eq!(reroll.state.phase, VariantSessionPhase::HaltedForReRoll);
        assert_eq!(reroll.spawned_fork_session_id.as_deref(), Some("sess-1-reroll-1"));
    }
}
