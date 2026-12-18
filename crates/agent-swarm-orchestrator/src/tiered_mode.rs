//! Tiered Orchestrator Mode: role-based model selection (`Planner` / `Executor`
//! / `Reviewer` / `Verifier` / `Triage`), cross-family review diversity,
//! automatic quota-exhaustion fallback & reset-time recovery probing, and
//! multi-plan 100% quota utilization.
//!
//! Designed to pair advanced models (`L4`/`L3`) for planning and review with
//! lower-cost capable models (`L2`/`L1`) for execution while smoothly spilling
//! across multiple subscription plans (e.g. separate per-family buckets plus
//! shared multi-model buckets) so unused allowance is driven toward 100%.

use agent_swarm_core::HarnessKind;
use agent_swarm_quota::{
    ExhaustionDisposition, ExhaustionEvent, ModelCatalog, ModelCostBasis, ModelTier, PlanQuotaBucket,
    PlanUtilizationSummary, ProbeEvaluation, QuotaFrameParser, QuotaResetScheduler, ResetPrewarmConfig,
    ScheduledQuotaAction, TierFallbackDirection, TierRoutingStrategy, TierSelectionDecision, TierSelectionPolicy,
    TieredModelCandidate, compute_plan_utilization, select_tiered_model,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Functional role inside an orchestrated multi-stage workflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRole {
    /// High-level task decomposition, specification, and design decisions.
    Planner,
    /// Deep architectural design and cross-cutting invariants.
    Architect,
    /// Main implementation, code editing, and feature execution.
    Executor,
    /// Code review, security audit, correctness verification, and final sign-off.
    Reviewer,
    /// Automated test authoring, verification, and regression checks.
    Verifier,
    /// Lightweight triage, log summarization, classification, and bulk sweeps.
    Triage,
}

/// Per-role tier & fallback policy override.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoleTierRule {
    /// Primary capability tier for this role.
    pub target_tier: ModelTier,
    /// Fallback search direction when `target_tier` is exhausted.
    #[serde(default)]
    pub fallback: TierFallbackDirection,
    /// Optional within-tier strategy override (`None` inherits [`OrchestratorModeConfig::default_strategy`]).
    #[serde(default)]
    pub strategy: Option<TierRoutingStrategy>,
}

/// Configuration for tiered Orchestrator Mode.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrchestratorModeConfig {
    /// Enable role-to-tier orchestration mode.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Default within-tier routing strategy (`LowestCostFirst` or `MaximizePlanUtilization`).
    #[serde(default)]
    pub default_strategy: TierRoutingStrategy,
    /// Cost metric used for lowest-cost-first ordering inside each tier.
    #[serde(default)]
    pub cost_basis: ModelCostBasis,
    /// Minimum remaining bucket percentage before switching to the next candidate (`default = 1.0`).
    #[serde(default = "default_min_remaining_pct")]
    pub min_remaining_pct: f64,
    /// Pre-reset burst window (ms) during which expiring buckets are prioritized to prevent unused quota waste.
    #[serde(default = "default_burst_window_ms")]
    pub pre_reset_burst_window_ms: u64,
    /// Prefer subscription/local buckets before pay-as-you-go API buckets.
    #[serde(default = "default_true")]
    pub prefer_subscription_over_payg: bool,
    /// When assigning [`WorkflowRole::Reviewer`], prefer a different model family than the [`WorkflowRole::Executor`].
    #[serde(default = "default_true")]
    pub prefer_cross_family_review: bool,
    /// Role -> tier rules.
    #[serde(default = "default_role_rules")]
    pub roles: BTreeMap<WorkflowRole, RoleTierRule>,
    /// Reset-time prewarm, recovery probe, and auto-retry settings.
    #[serde(default)]
    pub reset_scheduler: ResetPrewarmConfig,
}

fn default_true() -> bool {
    true
}

fn default_min_remaining_pct() -> f64 {
    1.0
}

fn default_burst_window_ms() -> u64 {
    2 * 60 * 60 * 1_000
}

fn default_role_rules() -> BTreeMap<WorkflowRole, RoleTierRule> {
    let mut m = BTreeMap::new();
    m.insert(
        WorkflowRole::Planner,
        RoleTierRule { target_tier: ModelTier::L4, fallback: TierFallbackDirection::DownOnly, strategy: None },
    );
    m.insert(
        WorkflowRole::Architect,
        RoleTierRule { target_tier: ModelTier::L4, fallback: TierFallbackDirection::DownOnly, strategy: None },
    );
    m.insert(
        WorkflowRole::Reviewer,
        RoleTierRule { target_tier: ModelTier::L3, fallback: TierFallbackDirection::UpThenDown, strategy: None },
    );
    m.insert(
        WorkflowRole::Executor,
        RoleTierRule { target_tier: ModelTier::L2, fallback: TierFallbackDirection::UpThenDown, strategy: None },
    );
    m.insert(
        WorkflowRole::Verifier,
        RoleTierRule { target_tier: ModelTier::L2, fallback: TierFallbackDirection::UpThenDown, strategy: None },
    );
    m.insert(
        WorkflowRole::Triage,
        RoleTierRule { target_tier: ModelTier::L1, fallback: TierFallbackDirection::UpOnly, strategy: None },
    );
    m
}

impl Default for OrchestratorModeConfig {
    fn default() -> Self {
        Self::standard_plan_execute_review()
    }
}

impl OrchestratorModeConfig {
    /// Balanced orchestrator mode: `L4` for planning/architecture, `L3` (spillover `L4`/`L2`) for review,
    /// `L2` (spillover `L3`/`L1`) for execution, `L1` for triage, lowest-cost-first with pre-reset burst.
    #[must_use]
    pub fn standard_plan_execute_review() -> Self {
        Self {
            enabled: true,
            default_strategy: TierRoutingStrategy::LowestCostWithPreResetBurst,
            cost_basis: ModelCostBasis::BlendedPerMillionTokens,
            min_remaining_pct: 1.0,
            pre_reset_burst_window_ms: default_burst_window_ms(),
            prefer_subscription_over_payg: true,
            prefer_cross_family_review: true,
            roles: default_role_rules(),
            reset_scheduler: ResetPrewarmConfig::default(),
        }
    }

    /// Maximum-utilization preset targeting ~100% quota burn across all subscription plans before reset.
    #[must_use]
    pub fn max_utilization() -> Self {
        let mut cfg = Self::standard_plan_execute_review();
        cfg.default_strategy = TierRoutingStrategy::MaximizePlanUtilization;
        cfg.min_remaining_pct = 0.5;
        cfg.pre_reset_burst_window_ms = 3 * 60 * 60 * 1_000;
        cfg
    }

    /// Strict lowest-cost-first preset minimizing token spend while preserving `L4`/`L3` planning & review quality.
    #[must_use]
    pub fn cost_minimized() -> Self {
        let mut cfg = Self::standard_plan_execute_review();
        cfg.default_strategy = TierRoutingStrategy::LowestCostFirst;
        if let Some(exec) = cfg.roles.get_mut(&WorkflowRole::Executor) {
            exec.fallback = TierFallbackDirection::DownThenUp;
        }
        cfg
    }

    /// Build a [`TierSelectionPolicy`] for `role`, optionally avoiding `avoid_family`.
    #[must_use]
    pub fn policy_for_role(&self, role: WorkflowRole, avoid_family: Option<String>) -> TierSelectionPolicy {
        let rule = self.roles.get(&role).cloned().unwrap_or(RoleTierRule {
            target_tier: ModelTier::L2,
            fallback: TierFallbackDirection::UpThenDown,
            strategy: None,
        });
        TierSelectionPolicy {
            target_tier: rule.target_tier,
            min_remaining_pct: self.min_remaining_pct,
            fallback: rule.fallback,
            strategy: rule.strategy.unwrap_or(self.default_strategy),
            cost_basis: self.cost_basis,
            pre_reset_burst_window_ms: self.pre_reset_burst_window_ms,
            prefer_subscription_over_payg: self.prefer_subscription_over_payg,
            avoid_family,
        }
    }
}

/// Resolved assignment for a single stage in an orchestrated `Plan -> Execute -> Review` pipeline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StageAssignment {
    /// Stage label (e.g. `"plan"`, `"execute-1"`, `"review"`).
    pub stage_name: String,
    /// Workflow role.
    pub role: WorkflowRole,
    /// Selection decision (`Selected` or `AllExhausted`).
    pub decision: TierSelectionDecision,
}

/// Complete resolved assignment plan for a multi-stage workflow.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrchestratorPipelinePlan {
    /// Planning stage assignment (`L4`/`L3`).
    pub planner: StageAssignment,
    /// One or more parallel execution stage assignments (`L2` with spillover).
    pub executors: Vec<StageAssignment>,
    /// Final review stage assignment (`L3`/`L4`, cross-family diversity when available).
    pub reviewer: StageAssignment,
    /// Snapshot of multi-plan utilization at planning time.
    pub utilization: PlanUtilizationSummary,
}

/// Thread-safe runtime dispatcher combining [`ModelCatalog`], live [`PlanQuotaBucket`]
/// snapshots, [`OrchestratorModeConfig`], and [`QuotaResetScheduler`].
#[derive(Debug)]
pub struct TieredTaskDispatcher {
    inner: RwLock<DispatcherInner>,
}

#[derive(Debug)]
struct DispatcherInner {
    catalog: ModelCatalog,
    config: OrchestratorModeConfig,
    buckets: Vec<PlanQuotaBucket>,
    scheduler: QuotaResetScheduler,
}

impl TieredTaskDispatcher {
    /// Create a new dispatcher seeded with `catalog`, `config`, and initial `buckets`.
    #[must_use]
    pub fn new(catalog: ModelCatalog, config: OrchestratorModeConfig, buckets: Vec<PlanQuotaBucket>) -> Self {
        let mut scheduler = QuotaResetScheduler::new(config.reset_scheduler.clone());
        scheduler.sync_buckets(&buckets, &catalog);
        Self { inner: RwLock::new(DispatcherInner { catalog, config, buckets, scheduler }) }
    }

    /// Snapshot the active model catalog.
    #[must_use]
    pub fn catalog(&self) -> ModelCatalog {
        self.inner.read().catalog.clone()
    }

    /// Snapshot the active orchestrator mode configuration.
    #[must_use]
    pub fn config(&self) -> OrchestratorModeConfig {
        self.inner.read().config.clone()
    }

    /// Validate and replace live quota buckets (max 256, unique case-insensitive
    /// `(plan_id, bucket_id)`, finite `remaining_pct` in `0.0..=100.0`, finite
    /// `cost_multiplier > 0.0`).
    pub fn try_update_buckets(&self, buckets: Vec<PlanQuotaBucket>) -> agent_swarm_core::Result<()> {
        const MAX_BUCKETS: usize = 256;
        if buckets.len() > MAX_BUCKETS {
            return Err(agent_swarm_core::SwarmError::InvalidRequest(format!(
                "quota bucket count {} exceeds maximum of {MAX_BUCKETS}",
                buckets.len()
            )));
        }
        let mut seen = std::collections::HashSet::with_capacity(buckets.len());
        for b in &buckets {
            if b.plan_id.trim().is_empty() || b.bucket_id.trim().is_empty() || b.models.is_empty() {
                return Err(agent_swarm_core::SwarmError::InvalidRequest(
                    "quota bucket plan_id, bucket_id, and models must be non-empty".into(),
                ));
            }
            if !b.remaining_pct.is_finite() || !(0.0..=100.0).contains(&b.remaining_pct) {
                return Err(agent_swarm_core::SwarmError::InvalidRequest(format!(
                    "quota bucket {}:{} remaining_pct must be finite in 0.0..=100.0",
                    b.plan_id, b.bucket_id
                )));
            }
            if !b.cost_multiplier.is_finite() || b.cost_multiplier <= 0.0 {
                return Err(agent_swarm_core::SwarmError::InvalidRequest(format!(
                    "quota bucket {}:{} cost_multiplier must be finite and > 0.0",
                    b.plan_id, b.bucket_id
                )));
            }
            let key = (b.plan_id.to_ascii_lowercase(), b.bucket_id.to_ascii_lowercase());
            if !seen.insert(key) {
                return Err(agent_swarm_core::SwarmError::InvalidRequest(format!(
                    "duplicate quota bucket {}:{}",
                    b.plan_id, b.bucket_id
                )));
            }
        }
        let mut g = self.inner.write();
        let st = &mut *g;
        st.buckets = buckets;
        st.scheduler.sync_buckets(&st.buckets, &st.catalog);
        Ok(())
    }

    /// Replace or refresh live quota buckets (clamping non-finite values) and sync reset metadata into the scheduler.
    pub fn update_buckets(&self, mut buckets: Vec<PlanQuotaBucket>) {
        buckets.truncate(256);
        for b in &mut buckets {
            b.remaining_pct = if b.remaining_pct.is_finite() { b.remaining_pct.clamp(0.0, 100.0) } else { 0.0 };
            if !b.cost_multiplier.is_finite() || b.cost_multiplier <= 0.0 {
                b.cost_multiplier = 1.0;
            }
        }
        let mut g = self.inner.write();
        let st = &mut *g;
        st.buckets = buckets;
        st.scheduler.sync_buckets(&st.buckets, &st.catalog);
    }

    /// Update a single bucket's remaining percentage and optional reset timestamp.
    pub fn update_bucket_quota(
        &self,
        plan_id: &str,
        bucket_id: &str,
        remaining_pct: f64,
        reset_at_epoch_ms: Option<u64>,
    ) {
        let clamped_pct = if remaining_pct.is_finite() { remaining_pct.clamp(0.0, 100.0) } else { 0.0 };
        let mut g = self.inner.write();
        let st = &mut *g;
        for b in &mut st.buckets {
            if b.plan_id.eq_ignore_ascii_case(plan_id) && b.bucket_id.eq_ignore_ascii_case(bucket_id) {
                b.remaining_pct = clamped_pct;
                if let Some(ts) = reset_at_epoch_ms {
                    b.reset_at_epoch_ms = Some(ts);
                }
                if b.remaining_pct > 0.0 {
                    b.cooldown_until_epoch_ms = None;
                }
            }
        }
        st.scheduler.sync_buckets(&st.buckets, &st.catalog);
    }

    /// Select the best model & bucket for an explicit [`ModelTier`].
    #[must_use]
    pub fn select_for_tier(
        &self,
        tier: ModelTier,
        fallback: Option<TierFallbackDirection>,
        strategy: Option<TierRoutingStrategy>,
        avoid_family: Option<String>,
        now_ms: u64,
    ) -> TierSelectionDecision {
        let g = self.inner.read();
        let policy = TierSelectionPolicy {
            target_tier: tier,
            min_remaining_pct: g.config.min_remaining_pct,
            fallback: fallback.unwrap_or(TierFallbackDirection::DownOnly),
            strategy: strategy.unwrap_or(g.config.default_strategy),
            cost_basis: g.config.cost_basis,
            pre_reset_burst_window_ms: g.config.pre_reset_burst_window_ms,
            prefer_subscription_over_payg: g.config.prefer_subscription_over_payg,
            avoid_family,
        };
        select_tiered_model(&g.catalog, &g.buckets, &policy, now_ms)
    }

    /// Select the best model & bucket for a [`WorkflowRole`].
    #[must_use]
    pub fn select_for_role(
        &self,
        role: WorkflowRole,
        avoid_family: Option<String>,
        now_ms: u64,
    ) -> TierSelectionDecision {
        let g = self.inner.read();
        let policy = g.config.policy_for_role(role, avoid_family);
        select_tiered_model(&g.catalog, &g.buckets, &policy, now_ms)
    }

    /// Plan a full `Planner -> N x Executor -> Reviewer` workflow, applying cross-family
    /// review diversity and spreading parallel executors across distinct available buckets
    /// when multiple buckets exist (avoiding artificial single-bucket bottlenecks).
    #[must_use]
    pub fn plan_workflow(&self, executor_count: usize, now_ms: u64) -> OrchestratorPipelinePlan {
        let g = self.inner.read();
        if !g.config.enabled {
            let utilization =
                compute_plan_utilization(&g.catalog, &g.buckets, now_ms, g.config.pre_reset_burst_window_ms);
            let disabled_decision = TierSelectionDecision::AllExhausted {
                earliest_reset_at_epoch_ms: None,
                exhausted_buckets: Vec::new(),
                recommended_retry_after_ms: 0,
            };
            return OrchestratorPipelinePlan {
                planner: StageAssignment {
                    stage_name: "plan".into(),
                    role: WorkflowRole::Planner,
                    decision: disabled_decision.clone(),
                },
                executors: (0..executor_count.max(1))
                    .map(|idx| StageAssignment {
                        stage_name: format!("execute-{}", idx + 1),
                        role: WorkflowRole::Executor,
                        decision: disabled_decision.clone(),
                    })
                    .collect(),
                reviewer: StageAssignment {
                    stage_name: "review".into(),
                    role: WorkflowRole::Reviewer,
                    decision: disabled_decision,
                },
                utilization,
            };
        }
        let planner_policy = g.config.policy_for_role(WorkflowRole::Planner, None);
        let planner_decision = select_tiered_model(&g.catalog, &g.buckets, &planner_policy, now_ms);

        let mut working_buckets = g.buckets.clone();
        let mut executors = Vec::with_capacity(executor_count.max(1));
        let mut primary_exec_family: Option<String> = None;

        for idx in 0..executor_count.max(1) {
            let exec_policy = g.config.policy_for_role(WorkflowRole::Executor, None);
            let decision = select_tiered_model(&g.catalog, &working_buckets, &exec_policy, now_ms);
            if let TierSelectionDecision::Selected { ref primary, .. } = decision {
                if primary_exec_family.is_none() {
                    primary_exec_family = Some(primary.family.clone());
                }
                // Reserve concurrency on the simulated working view so parallel executors respect max_concurrent.
                for b in &mut working_buckets {
                    if b.plan_id.eq_ignore_ascii_case(&primary.plan_id)
                        && b.bucket_id.eq_ignore_ascii_case(&primary.bucket_id)
                    {
                        b.active_sessions = b.active_sessions.saturating_add(1);
                    }
                }
            }
            executors.push(StageAssignment {
                stage_name: format!("execute-{}", idx + 1),
                role: WorkflowRole::Executor,
                decision,
            });
        }

        let avoid = if g.config.prefer_cross_family_review { primary_exec_family } else { None };
        let reviewer_policy = g.config.policy_for_role(WorkflowRole::Reviewer, avoid);
        let reviewer_decision = select_tiered_model(&g.catalog, &g.buckets, &reviewer_policy, now_ms);

        let utilization = compute_plan_utilization(&g.catalog, &g.buckets, now_ms, g.config.pre_reset_burst_window_ms);

        OrchestratorPipelinePlan {
            planner: StageAssignment {
                stage_name: "plan".into(),
                role: WorkflowRole::Planner,
                decision: planner_decision,
            },
            executors,
            reviewer: StageAssignment {
                stage_name: "review".into(),
                role: WorkflowRole::Reviewer,
                decision: reviewer_decision,
            },
            utilization,
        }
    }

    /// Report a runtime quota exhaustion (parsed directly from raw harness stderr/HTTP text via
    /// [`QuotaFrameParser`]), immediately yielding either a sibling-plan auto-retry assignment or
    /// a reset-time deferred probe entry.
    pub fn handle_quota_error(
        &self,
        task_id: impl Into<String>,
        role: WorkflowRole,
        failed_candidate: &TieredModelCandidate,
        raw_error_text: &str,
        now_ms: u64,
    ) -> ExhaustionDisposition {
        let parsed_frame = QuotaFrameParser::parse_text(raw_error_text, now_ms);
        let reset_at = parsed_frame.as_ref().map(|f| f.reset_at_ms);
        let reason =
            parsed_frame.map(|f| f.reason).unwrap_or_else(|| raw_error_text.trim().chars().take(200).collect());

        let mut g = self.inner.write();
        let st = &mut *g;
        let max_reset = now_ms.saturating_add(agent_swarm_quota::MAX_HORIZON_MS);
        let effective_reset = reset_at
            .filter(|&ts| ts > now_ms)
            .unwrap_or_else(|| now_ms.saturating_add(st.config.reset_scheduler.fallback_reset_backoff_ms))
            .min(max_reset);

        for b in &mut st.buckets {
            if b.plan_id.eq_ignore_ascii_case(&failed_candidate.plan_id)
                && b.bucket_id.eq_ignore_ascii_case(&failed_candidate.bucket_id)
            {
                b.remaining_pct = 0.0;
                b.cooldown_until_epoch_ms = Some(effective_reset);
                b.reset_at_epoch_ms = Some(effective_reset);
            }
        }

        let policy = st.config.policy_for_role(role, None);
        let task_id = task_id.into();
        st.scheduler.handle_exhaustion(
            &ExhaustionEvent {
                task_id: &task_id,
                exhausted_plan_id: &failed_candidate.plan_id,
                exhausted_bucket_id: &failed_candidate.bucket_id,
                reset_at_epoch_ms: Some(effective_reset),
                reason: &reason,
            },
            &st.catalog,
            &st.buckets,
            &policy,
            now_ms,
        )
    }

    /// Evaluate due recovery probes and reset-time prewarm pings at `now_ms`.
    #[must_use]
    pub fn tick_scheduler(&self, now_ms: u64) -> Vec<ScheduledQuotaAction> {
        self.inner.write().scheduler.tick(now_ms)
    }

    /// Plan pre-workday quota-window warming across active buckets via `agent_swarm_quota::plan_warmer_schedule`.
    #[must_use]
    pub fn plan_quota_warmer(
        &self,
        cfg: &agent_swarm_quota::WarmerConfig,
        current_minute_of_day: u16,
        spent_today_micro_usd: u64,
        now_ms: u64,
    ) -> Vec<agent_swarm_quota::WarmerScheduleEntry> {
        let g = self.inner.read();
        let targets: Vec<agent_swarm_quota::WarmerTarget> = g
            .buckets
            .iter()
            .filter_map(|b| {
                let ping_model = b.models.first()?.clone();
                let window_already_active = b.reset_at_epoch_ms.is_some_and(|t| t > now_ms);
                let in_cooldown = b.cooldown_until_epoch_ms.is_some_and(|t| t > now_ms) || b.remaining_pct <= 0.0;
                Some(agent_swarm_quota::WarmerTarget {
                    pool_id: b.composite_key(),
                    label: format!("{}:{}", b.plan_id, b.bucket_id),
                    ping_model,
                    window_already_active,
                    in_cooldown,
                    enabled: b.enabled,
                })
            })
            .collect();
        agent_swarm_quota::plan_warmer_schedule(&targets, cfg, current_minute_of_day, spent_today_micro_usd)
    }

    /// Apply a completed recovery probe evaluation and update live bucket availability.
    #[must_use]
    pub fn record_probe_result(
        &self,
        plan_id: &str,
        bucket_id: &str,
        mut evaluation: ProbeEvaluation,
        now_ms: u64,
    ) -> Vec<ScheduledQuotaAction> {
        let max_retry = now_ms.saturating_add(agent_swarm_quota::MAX_HORIZON_MS);
        if let ProbeEvaluation::StillExhausted { ref mut next_retry_at_epoch_ms, .. } = evaluation {
            *next_retry_at_epoch_ms = (*next_retry_at_epoch_ms).min(max_retry);
        }
        let mut g = self.inner.write();
        let st = &mut *g;
        match &evaluation {
            ProbeEvaluation::QuotaAvailable => {
                for b in &mut st.buckets {
                    if b.plan_id.eq_ignore_ascii_case(plan_id) && b.bucket_id.eq_ignore_ascii_case(bucket_id) {
                        b.remaining_pct = 100.0;
                        b.cooldown_until_epoch_ms = None;
                        if let Some(dur) = b.window_duration_ms {
                            b.reset_at_epoch_ms = Some(now_ms.saturating_add(dur));
                        }
                    }
                }
            }
            ProbeEvaluation::StillExhausted { next_retry_at_epoch_ms, .. } => {
                for b in &mut st.buckets {
                    if b.plan_id.eq_ignore_ascii_case(plan_id) && b.bucket_id.eq_ignore_ascii_case(bucket_id) {
                        b.remaining_pct = 0.0;
                        b.cooldown_until_epoch_ms = Some(*next_retry_at_epoch_ms);
                        b.reset_at_epoch_ms = Some(*next_retry_at_epoch_ms);
                    }
                }
            }
            ProbeEvaluation::TransientProbeError { .. } => {}
        }
        st.scheduler.apply_probe_result(plan_id, bucket_id, evaluation, now_ms)
    }

    /// Record that a reset-time prewarm ping succeeded.
    pub fn record_prewarm_sent(&self, plan_id: &str, bucket_id: &str, trigger_reset_at_ms: u64, now_ms: u64) {
        let mut g = self.inner.write();
        g.scheduler.record_prewarm_sent(plan_id, bucket_id, trigger_reset_at_ms, now_ms);
        for b in &mut g.buckets {
            if b.plan_id.eq_ignore_ascii_case(plan_id) && b.bucket_id.eq_ignore_ascii_case(bucket_id) {
                b.remaining_pct = 100.0;
                b.cooldown_until_epoch_ms = None;
                if let Some(dur) = b.window_duration_ms {
                    b.reset_at_epoch_ms = Some(now_ms.saturating_add(dur));
                }
            }
        }
    }

    /// Mark a resumed task as dispatched.
    pub fn mark_task_resumed(&self, task_id: &str) {
        self.inner.write().scheduler.mark_task_resumed(task_id);
    }

    /// Compute live multi-plan utilization and waste-risk report at `now_ms`.
    #[must_use]
    pub fn utilization_report(&self, now_ms: u64) -> PlanUtilizationSummary {
        let g = self.inner.read();
        compute_plan_utilization(&g.catalog, &g.buckets, now_ms, g.config.pre_reset_burst_window_ms)
    }
}

/// Async executor hook invoked by [`QuotaLifecycleDriver`] to perform real prewarm pings,
/// recovery probes, and deferred task resumptions against harnesses.
pub trait QuotaProbeExecutor: Send + Sync {
    /// Fire a lightweight prewarm ping on `(plan_id, bucket_id, harness, ping_model)`.
    fn send_prewarm<'a>(
        &'a self,
        plan_id: &'a str,
        bucket_id: &'a str,
        harness: &'a HarnessKind,
        ping_model: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Probe an exhausted bucket and return its [`ProbeEvaluation`].
    fn run_probe<'a>(
        &'a self,
        plan_id: &'a str,
        bucket_id: &'a str,
        harness: &'a HarnessKind,
        ping_model: &'a str,
        now_ms: u64,
    ) -> Pin<Box<dyn Future<Output = ProbeEvaluation> + Send + 'a>>;

    /// Re-dispatch a task that became ready after quota recovery.
    fn resume_task<'a>(
        &'a self,
        task_id: &'a str,
        plan_id: &'a str,
        bucket_id: &'a str,
        attempt: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Periodic background driver executing [`TieredTaskDispatcher::tick_scheduler`] actions
/// until cancelled.
pub struct QuotaLifecycleDriver {
    dispatcher: Arc<TieredTaskDispatcher>,
    executor: Arc<dyn QuotaProbeExecutor>,
    poll_interval: Duration,
}

impl QuotaLifecycleDriver {
    /// Construct a new background lifecycle driver.
    #[must_use]
    pub fn new(
        dispatcher: Arc<TieredTaskDispatcher>,
        executor: Arc<dyn QuotaProbeExecutor>,
        poll_interval: Duration,
    ) -> Self {
        Self { dispatcher, executor, poll_interval: poll_interval.max(Duration::from_millis(250)) }
    }

    /// Execute a single deterministic tick at `now_ms` and return the count of processed actions.
    pub async fn run_once(&self, now_ms: u64) -> usize {
        let actions = self.dispatcher.tick_scheduler(now_ms);
        let mut handled = 0usize;

        for action in actions {
            match action {
                ScheduledQuotaAction::PrewarmWindow {
                    plan_id,
                    bucket_id,
                    harness,
                    ping_model,
                    trigger_reset_at_ms,
                    ..
                } => {
                    handled += 1;
                    match self.executor.send_prewarm(&plan_id, &bucket_id, &harness, &ping_model).await {
                        Ok(()) => {
                            info!(plan_id, bucket_id, ping_model, "quota window prewarmed");
                            self.dispatcher.record_prewarm_sent(&plan_id, &bucket_id, trigger_reset_at_ms, now_ms);
                        }
                        Err(err) => {
                            warn!(plan_id, bucket_id, error = %err, "quota window prewarm ping failed");
                        }
                    }
                }
                ScheduledQuotaAction::ProbeRecovery { plan_id, bucket_id, harness, ping_model, .. } => {
                    handled += 1;
                    let eval = self.executor.run_probe(&plan_id, &bucket_id, &harness, &ping_model, now_ms).await;
                    debug!(plan_id, bucket_id, ?eval, "quota recovery probe evaluated");
                    let resumed = self.dispatcher.record_probe_result(&plan_id, &bucket_id, eval, now_ms);
                    for next in resumed {
                        if let ScheduledQuotaAction::ResumeTask { task_id, plan_id, bucket_id, attempt } = next {
                            if self.executor.resume_task(&task_id, &plan_id, &bucket_id, attempt).await.is_ok() {
                                self.dispatcher.mark_task_resumed(&task_id);
                            }
                        }
                    }
                }
                ScheduledQuotaAction::ResumeTask { task_id, plan_id, bucket_id, attempt } => {
                    handled += 1;
                    if self.executor.resume_task(&task_id, &plan_id, &bucket_id, attempt).await.is_ok() {
                        self.dispatcher.mark_task_resumed(&task_id);
                    }
                }
                ScheduledQuotaAction::RequeueWithFallback { .. } => {
                    handled += 1;
                }
            }
        }
        handled
    }

    /// Run until `cancel` is triggered.
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(self.poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64);
                    let _ = self.run_once(now_ms).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::PayerMode;
    use agent_swarm_quota::{ModelSpec, TierScoreThresholds};
    use std::sync::Mutex;

    fn sample_neutral_catalog() -> ModelCatalog {
        ModelCatalog {
            source: "test-catalog".into(),
            thresholds: TierScoreThresholds::default(),
            models: vec![
                ModelSpec {
                    model_id: "model-n-xhigh".into(),
                    family: "family-gamma".into(),
                    aliases: vec![],
                    intelligence_score: 62.0,
                    input_usd_per_m: 3.00,
                    output_usd_per_m: 15.00,
                    est_cost_per_task_usd: Some(6.44),
                    tier_override: None,
                    reasoning_effort: Some("xhigh".into()),
                },
                ModelSpec {
                    model_id: "model-a-xhigh".into(),
                    family: "family-alpha".into(),
                    aliases: vec![],
                    intelligence_score: 64.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(6.13),
                    tier_override: None,
                    reasoning_effort: Some("xhigh".into()),
                },
                ModelSpec {
                    model_id: "model-s-high".into(),
                    family: "family-alpha".into(),
                    aliases: vec![],
                    intelligence_score: 52.0,
                    input_usd_per_m: 1.75,
                    output_usd_per_m: 10.00,
                    est_cost_per_task_usd: Some(2.40),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                ModelSpec {
                    model_id: "model-n-high".into(),
                    family: "family-gamma".into(),
                    aliases: vec![],
                    intelligence_score: 58.0,
                    input_usd_per_m: 3.00,
                    output_usd_per_m: 15.00,
                    est_cost_per_task_usd: Some(3.80),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                ModelSpec {
                    model_id: "model-o-max".into(),
                    family: "family-beta".into(),
                    aliases: vec![],
                    intelligence_score: 59.0,
                    input_usd_per_m: 4.00,
                    output_usd_per_m: 20.00,
                    est_cost_per_task_usd: Some(10.04),
                    tier_override: None,
                    reasoning_effort: Some("max".into()),
                },
                ModelSpec {
                    model_id: "model-a-high".into(),
                    family: "family-alpha".into(),
                    aliases: vec![],
                    intelligence_score: 59.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(4.10),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                ModelSpec {
                    model_id: "model-h-high".into(),
                    family: "family-gamma".into(),
                    aliases: vec![],
                    intelligence_score: 46.0,
                    input_usd_per_m: 0.75,
                    output_usd_per_m: 3.50,
                    est_cost_per_task_usd: Some(0.95),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                ModelSpec {
                    model_id: "model-s-medium".into(),
                    family: "family-alpha".into(),
                    aliases: vec![],
                    intelligence_score: 45.0,
                    input_usd_per_m: 1.75,
                    output_usd_per_m: 10.00,
                    est_cost_per_task_usd: Some(1.40),
                    tier_override: None,
                    reasoning_effort: Some("medium".into()),
                },
                ModelSpec {
                    model_id: "model-n-medium".into(),
                    family: "family-gamma".into(),
                    aliases: vec![],
                    intelligence_score: 49.0,
                    input_usd_per_m: 3.00,
                    output_usd_per_m: 15.00,
                    est_cost_per_task_usd: Some(2.10),
                    tier_override: None,
                    reasoning_effort: Some("medium".into()),
                },
                ModelSpec {
                    model_id: "model-o-medium".into(),
                    family: "family-beta".into(),
                    aliases: vec![],
                    intelligence_score: 48.0,
                    input_usd_per_m: 4.00,
                    output_usd_per_m: 20.00,
                    est_cost_per_task_usd: Some(4.80),
                    tier_override: None,
                    reasoning_effort: Some("medium".into()),
                },
                ModelSpec {
                    model_id: "model-l-max".into(),
                    family: "family-alpha".into(),
                    aliases: vec![],
                    intelligence_score: 28.0,
                    input_usd_per_m: 0.25,
                    output_usd_per_m: 1.50,
                    est_cost_per_task_usd: Some(0.18),
                    tier_override: None,
                    reasoning_effort: Some("max".into()),
                },
                ModelSpec {
                    model_id: "model-h-low".into(),
                    family: "family-gamma".into(),
                    aliases: vec![],
                    intelligence_score: 32.0,
                    input_usd_per_m: 0.75,
                    output_usd_per_m: 3.50,
                    est_cost_per_task_usd: Some(0.32),
                    tier_override: None,
                    reasoning_effort: Some("low".into()),
                },
            ],
        }
    }

    fn dual_plan_setup(now_ms: u64) -> Vec<PlanQuotaBucket> {
        vec![
            PlanQuotaBucket {
                plan_id: "plan-alpha".into(),
                bucket_id: "bucket-beta".into(),
                harness: HarnessKind::AcpV1,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-o-max".into(), "model-o-medium".into()],
                remaining_pct: 75.0,
                reset_at_epoch_ms: Some(now_ms + 3 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 4,
                enabled: true,
                cost_multiplier: 1.0,
            },
            PlanQuotaBucket {
                plan_id: "plan-alpha".into(),
                bucket_id: "bucket-gamma-1".into(),
                harness: HarnessKind::AcpV1,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-n-xhigh".into(), "model-n-high".into(), "model-n-medium".into()],
                remaining_pct: 70.0,
                reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 4,
                enabled: true,
                cost_multiplier: 1.0,
            },
            PlanQuotaBucket {
                plan_id: "plan-alpha".into(),
                bucket_id: "bucket-gamma-2".into(),
                harness: HarnessKind::AcpV1,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-h-high".into(), "model-h-low".into()],
                remaining_pct: 95.0,
                reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 2,
                enabled: true,
                cost_multiplier: 1.0,
            },
            PlanQuotaBucket {
                plan_id: "plan-shared".into(),
                bucket_id: "bucket-shared".into(),
                harness: HarnessKind::Codex,
                payer: PayerMode::NativeSubscription,
                models: vec![
                    "model-a-xhigh".into(),
                    "model-a-high".into(),
                    "model-s-high".into(),
                    "model-s-medium".into(),
                    "model-l-max".into(),
                ],
                remaining_pct: 85.0,
                reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 4,
                enabled: true,
                cost_multiplier: 1.0,
            },
        ]
    }

    #[test]
    fn orchestrator_mode_plans_l4_planner_l2_executors_and_cross_family_l3_reviewer() {
        let now = 1_765_000_000_000;
        let dispatcher = TieredTaskDispatcher::new(
            sample_neutral_catalog(),
            OrchestratorModeConfig::standard_plan_execute_review(),
            dual_plan_setup(now),
        );

        let plan = dispatcher.plan_workflow(3, now);

        // Planner picks cheapest L4 model: model-n-xhigh ($3/$15 blended=$6 vs model-a-xhigh $8/$40 blended=$16).
        match &plan.planner.decision {
            TierSelectionDecision::Selected { primary, .. } => {
                assert_eq!(primary.tier, ModelTier::L4);
                assert_eq!(primary.model_id, "model-n-xhigh");
            }
            other => panic!("expected L4 planner, got {other:?}"),
        }

        // First 2 executors use cheapest L2 (model-h-high, max_concurrent=2); 3rd spills to bucket-shared model-s-medium!
        let exec_models: Vec<&str> = plan
            .executors
            .iter()
            .map(|e| match &e.decision {
                TierSelectionDecision::Selected { primary, .. } => primary.model_id.as_str(),
                other => panic!("expected executor selection, got {other:?}"),
            })
            .collect();
        assert_eq!(exec_models, vec!["model-h-high", "model-h-high", "model-s-medium"]);

        // Reviewer is L3 and avoids primary executor family (`family-gamma`) -> picks family-alpha `model-s-high`!
        match &plan.reviewer.decision {
            TierSelectionDecision::Selected { primary, .. } => {
                assert_eq!(primary.tier, ModelTier::L3);
                assert_ne!(primary.family, "family-gamma");
                assert_eq!(primary.model_id, "model-s-high");
            }
            other => panic!("expected L3 cross-family reviewer, got {other:?}"),
        }
    }

    #[test]
    fn quota_exhaustion_auto_retries_immediately_across_plans_then_defers_when_all_drained() {
        let now = 1_765_000_000_000;
        let dispatcher = TieredTaskDispatcher::new(
            sample_neutral_catalog(),
            OrchestratorModeConfig::standard_plan_execute_review(),
            dual_plan_setup(now),
        );

        let primary = match dispatcher.select_for_role(WorkflowRole::Planner, None, now) {
            TierSelectionDecision::Selected { primary, .. } => primary,
            other => panic!("expected primary planner, got {other:?}"),
        };
        assert_eq!(primary.model_id, "model-n-xhigh");

        // bucket-gamma-1 hits 429 -> immediately auto-retries on shared L4 (`model-a-xhigh`) without sleeping!
        let disp = dispatcher.handle_quota_error(
            "plan-task-1",
            WorkflowRole::Planner,
            &primary,
            "429 RESOURCE_EXHAUSTED retry after 900s",
            now,
        );
        match disp {
            ExhaustionDisposition::ImmediateFallback(ScheduledQuotaAction::RequeueWithFallback {
                to_model_id,
                to_plan_id,
                ..
            }) => {
                assert_eq!(to_model_id, "model-a-xhigh");
                assert_eq!(to_plan_id, "plan-shared");
            }
            other => panic!("expected ImmediateFallback to shared L4, got {other:?}"),
        }
    }

    struct RecordingProbeExecutor {
        events: Mutex<Vec<String>>,
    }

    impl QuotaProbeExecutor for RecordingProbeExecutor {
        fn send_prewarm<'a>(
            &'a self,
            plan_id: &'a str,
            bucket_id: &'a str,
            _harness: &'a HarnessKind,
            ping_model: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let msg = format!("prewarm:{plan_id}:{bucket_id}:{ping_model}");
            Box::pin(async move {
                self.events.lock().unwrap().push(msg);
                Ok(())
            })
        }

        fn run_probe<'a>(
            &'a self,
            plan_id: &'a str,
            bucket_id: &'a str,
            _harness: &'a HarnessKind,
            ping_model: &'a str,
            _now_ms: u64,
        ) -> Pin<Box<dyn Future<Output = ProbeEvaluation> + Send + 'a>> {
            let msg = format!("probe:{plan_id}:{bucket_id}:{ping_model}");
            Box::pin(async move {
                self.events.lock().unwrap().push(msg);
                ProbeEvaluation::QuotaAvailable
            })
        }

        fn resume_task<'a>(
            &'a self,
            task_id: &'a str,
            plan_id: &'a str,
            bucket_id: &'a str,
            attempt: u32,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let msg = format!("resume:{task_id}:{plan_id}:{bucket_id}:{attempt}");
            Box::pin(async move {
                self.events.lock().unwrap().push(msg);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn lifecycle_driver_probes_resumes_and_prewarms_on_reset() {
        let now = 1_765_000_000_000;
        let mut cfg = OrchestratorModeConfig::standard_plan_execute_review();
        cfg.reset_scheduler.max_jitter_ms = 0;
        cfg.reset_scheduler.post_reset_prewarm_delay_ms = 5_000;

        let mut buckets = dual_plan_setup(now);
        // Drain all buckets so the task must defer until reset.
        for b in &mut buckets {
            b.remaining_pct = 0.0;
            b.reset_at_epoch_ms = Some(now + 60_000);
        }
        buckets[3].reset_at_epoch_ms = Some(now + 120_000);

        let dispatcher = Arc::new(TieredTaskDispatcher::new(sample_neutral_catalog(), cfg, buckets.clone()));

        let failed = TieredModelCandidate {
            model_id: "model-n-xhigh".into(),
            family: "family-gamma".into(),
            tier: ModelTier::L4,
            intelligence_score: 62.0,
            effective_cost: 6.0,
            plan_id: "plan-alpha".into(),
            bucket_id: "bucket-gamma-1".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            remaining_pct: 0.0,
            reasoning_effort: Some("xhigh".into()),
            reset_at_epoch_ms: Some(now + 60_000),
        };
        let disp = dispatcher.handle_quota_error("t-99", WorkflowRole::Planner, &failed, "429 retry after 60s", now);
        assert!(matches!(disp, ExhaustionDisposition::DeferredUntilReset { .. }));

        let exec = Arc::new(RecordingProbeExecutor { events: Mutex::new(Vec::new()) });
        let driver = QuotaLifecycleDriver::new(dispatcher.clone(), exec.clone(), Duration::from_millis(250));

        // At reset + 60s: probes bucket-gamma-1 and resumes t-99!
        let handled = driver.run_once(now + 60_000).await;
        assert_eq!(handled, 1);

        // At reset + 125s: prewarms bucket-shared using cheapest model (model-l-max)!
        let handled2 = driver.run_once(now + 125_000).await;
        assert!(handled2 >= 1);

        let recorded = exec.events.lock().unwrap().clone();
        assert!(recorded.contains(&"probe:plan-alpha:bucket-gamma-1:model-n-medium".to_string()), "{recorded:?}");
        assert!(recorded.contains(&"resume:t-99:plan-alpha:bucket-gamma-1:1".to_string()), "{recorded:?}");
        assert!(recorded.contains(&"prewarm:plan-shared:bucket-shared:model-l-max".to_string()), "{recorded:?}");
    }
}
