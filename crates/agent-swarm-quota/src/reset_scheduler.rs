//! Reset-time-driven prewarm, recovery probe, and auto-retry scheduler.
//!
//! Coordinates [`AutoRetryPlanState`](crate::auto_retry::AutoRetryPlanState)
//! and [`PlanQuotaBucket`](crate::model_tiers::PlanQuotaBucket) snapshots so
//! exhausted or newly reset subscription windows are:
//! 1. **Prewarmed right on reset** (firing a tiny ping as soon as a rolling
//!    window resets so the next rolling clock starts immediately),
//! 2. **Probed deterministically** after exhaustion once `reset_at_epoch_ms`
//!    passes (deduplicated per bucket and gated by external coordinator leases),
//! 3. **Auto-retried** either immediately onto a healthy sibling model in the
//!    same/fallback tier across other plans, or automatically resumed once the
//!    recovery probe confirms capacity is back.

use crate::auto_retry::{
    AutoRetryPlanState, AutoRetryTaskEntry, AutoRetryTaskStatus, ProbeEvaluation, is_external_lease_active,
    is_probe_due, reset_key,
};
use crate::model_tiers::{
    ModelCatalog, PlanQuotaBucket, TierSelectionDecision, TierSelectionPolicy, select_tiered_model,
};
use agent_swarm_core::HarnessKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

/// Policy governing reset-time prewarming, recovery probing, and auto-retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetPrewarmConfig {
    /// Master toggle for reset-driven prewarming pings.
    pub prewarm_enabled: bool,
    /// Grace delay after `reset_at_epoch_ms` before sending a rolling-window prewarm ping (default `5_000` ms).
    pub post_reset_prewarm_delay_ms: u64,
    /// Optional lead time before `reset_at_epoch_ms` to pre-stage a ping for fixed-schedule windows (`0` = disabled).
    pub pre_reset_lead_ms: u64,
    /// Minimum interval between consecutive recovery probes per bucket (default `60_000` ms).
    pub probe_interval_ms: u64,
    /// Maximum automatic retry attempts per deferred task (`0` = unlimited).
    pub max_auto_retries: u32,
    /// Maximum deterministic hash-derived jitter (ms) spread across buckets to avoid thundering herds.
    pub max_jitter_ms: u64,
    /// Default fallback backoff (ms) when a bucket exhausts without reporting an explicit reset timestamp.
    pub fallback_reset_backoff_ms: u64,
}

impl Default for ResetPrewarmConfig {
    fn default() -> Self {
        Self {
            prewarm_enabled: true,
            post_reset_prewarm_delay_ms: 5_000,
            pre_reset_lead_ms: 0,
            probe_interval_ms: 60_000,
            max_auto_retries: 8,
            max_jitter_ms: 3_000,
            fallback_reset_backoff_ms: 5 * 60_000,
        }
    }
}

/// Per-bucket reset & prewarm tracking record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BucketResetState {
    /// Subscription/API plan identifier.
    pub plan_id: String,
    /// Bucket identifier within the plan.
    pub bucket_id: String,
    /// Harness used for prewarm/probe pings.
    pub harness: HarnessKind,
    /// Cheapest lightweight model ID inside this bucket to ping during prewarm/probe.
    pub ping_model: String,
    /// Current known remaining quota percentage (`0.0..=100.0`).
    pub remaining_pct: f64,
    /// Known reset timestamp (ms since Unix epoch).
    pub reset_at_epoch_ms: Option<u64>,
    /// Rolling window duration (ms), e.g. `18_000_000` for 5-hour rolling plans.
    pub window_duration_ms: Option<u64>,
    /// Whether this bucket currently has an active rolling window running.
    pub window_active: bool,
    /// Whether this bucket is opted into reset-time prewarming.
    pub prewarm_enabled: bool,
    /// Reset epoch timestamp for which a prewarm ping was already sent (prevents duplicate pings).
    pub last_prewarmed_reset_epoch_ms: Option<u64>,
    /// Last recovery probe timestamp (ms since Unix epoch).
    pub last_probe_at_epoch_ms: Option<u64>,
    /// Consecutive probe errors/exhaustions since the last healthy confirmation.
    pub consecutive_probe_failures: u32,
}

impl BucketResetState {
    /// Canonical deduplication key matching [`reset_key`].
    #[must_use]
    pub fn key(&self) -> String {
        reset_key(&self.plan_id, Some(&self.bucket_id))
    }

    /// Build a [`BucketResetState`] from a [`PlanQuotaBucket`], automatically choosing
    /// the cheapest model in the bucket as the `ping_model`.
    #[must_use]
    pub fn from_bucket(bucket: &PlanQuotaBucket, catalog: &ModelCatalog) -> Self {
        let ping_model = bucket
            .models
            .iter()
            .min_by(|a, b| {
                let sa = catalog.find(a);
                let sb = catalog.find(b);
                let ba = sa.map_or(f64::INFINITY, |s| s.blended_usd_per_m());
                let bb = sb.map_or(f64::INFINITY, |s| s.blended_usd_per_m());
                let ta = sa.and_then(|s| s.est_cost_per_task_usd).unwrap_or(ba);
                let tb = sb.and_then(|s| s.est_cost_per_task_usd).unwrap_or(bb);
                let ia = sa.map_or(f64::INFINITY, |s| s.intelligence_score);
                let ib = sb.map_or(f64::INFINITY, |s| s.intelligence_score);
                ba.partial_cmp(&bb)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| ta.partial_cmp(&tb).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| ia.partial_cmp(&ib).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.cmp(b))
            })
            .cloned()
            .unwrap_or_default();

        Self {
            plan_id: bucket.plan_id.clone(),
            bucket_id: bucket.bucket_id.clone(),
            harness: bucket.harness.clone(),
            ping_model,
            remaining_pct: bucket.remaining_pct,
            reset_at_epoch_ms: bucket.reset_at_epoch_ms,
            window_duration_ms: bucket.window_duration_ms,
            window_active: bucket.reset_at_epoch_ms.is_some(),
            prewarm_enabled: bucket.enabled,
            last_prewarmed_reset_epoch_ms: None,
            last_probe_at_epoch_ms: None,
            consecutive_probe_failures: 0,
        }
    }
}

/// Concrete side-effect action emitted by [`QuotaResetScheduler`] for the runtime to execute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ScheduledQuotaAction {
    /// Send a minimal prewarm ping to start the bucket's next rolling quota window promptly after reset.
    PrewarmWindow {
        /// Plan identifier.
        plan_id: String,
        /// Bucket identifier.
        bucket_id: String,
        /// Harness to ping.
        harness: HarnessKind,
        /// Lightweight model to ping.
        ping_model: String,
        /// Reset boundary that triggered this prewarm.
        trigger_reset_at_ms: u64,
        /// Human-readable reason.
        reason: String,
    },
    /// Probe an exhausted bucket whose `reset_at_epoch_ms` has arrived.
    ProbeRecovery {
        /// Plan identifier.
        plan_id: String,
        /// Bucket identifier.
        bucket_id: String,
        /// Harness to probe.
        harness: HarnessKind,
        /// Lightweight model to probe.
        ping_model: String,
        /// Deferred tasks waiting on this bucket.
        waiting_task_ids: Vec<String>,
    },
    /// Resume a deferred task after a recovery probe confirmed capacity is available.
    ResumeTask {
        /// Task identifier.
        task_id: String,
        /// Plan identifier.
        plan_id: String,
        /// Bucket identifier.
        bucket_id: String,
        /// Retry attempt number (1-based).
        attempt: u32,
    },
    /// Immediately re-dispatch a task onto a healthy alternative model/plan without waiting for reset.
    RequeueWithFallback {
        /// Task identifier.
        task_id: String,
        /// Exhausted bucket key.
        from_bucket_key: String,
        /// Replacement model ID.
        to_model_id: String,
        /// Replacement plan ID.
        to_plan_id: String,
        /// Replacement bucket ID.
        to_bucket_id: String,
        /// Replacement harness.
        to_harness: HarnessKind,
        /// Human-readable reason.
        reason: String,
    },
}

/// Result of reporting a task-level quota exhaustion to [`QuotaResetScheduler::handle_exhaustion`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum ExhaustionDisposition {
    /// Another healthy model/bucket was available immediately across the tiered pool.
    ImmediateFallback(ScheduledQuotaAction),
    /// All eligible tiers/plans are exhausted; task queued for automatic probe & resume at `resume_at_epoch_ms`.
    DeferredUntilReset {
        /// Task identifier.
        task_id: String,
        /// Bucket key that will be probed at reset.
        bucket_key: String,
        /// Predicted reset timestamp (ms since Unix epoch).
        resume_at_epoch_ms: u64,
    },
}

/// Inputs describing a runtime quota exhaustion event for [`QuotaResetScheduler::handle_exhaustion`].
#[derive(Clone, Debug)]
pub struct ExhaustionEvent<'a> {
    /// Task identifier that encountered exhaustion.
    pub task_id: &'a str,
    /// Plan identifier of the exhausted bucket.
    pub exhausted_plan_id: &'a str,
    /// Bucket identifier of the exhausted bucket.
    pub exhausted_bucket_id: &'a str,
    /// Optional explicit reset epoch timestamp (ms since Unix epoch).
    pub reset_at_epoch_ms: Option<u64>,
    /// Human-readable reason / redacted error snippet.
    pub reason: &'a str,
}

/// Pure, deterministic coordinator for reset-driven prewarming, recovery probing,
/// and cross-plan auto-retry.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct QuotaResetScheduler {
    /// Scheduler configuration.
    pub config: ResetPrewarmConfig,
    /// Per-bucket reset & prewarm state keyed by canonical `reset_key(plan_id, Some(bucket_id))`.
    pub buckets: BTreeMap<String, BucketResetState>,
    /// Deferred tasks awaiting quota recovery (plus optional external lease).
    pub retry_plan: AutoRetryPlanState,
}

impl QuotaResetScheduler {
    /// Create a new scheduler with `config`.
    #[must_use]
    pub fn new(config: ResetPrewarmConfig) -> Self {
        Self { config, buckets: BTreeMap::new(), retry_plan: AutoRetryPlanState::default() }
    }

    /// Upsert or refresh a bucket's reset state.
    pub fn upsert_bucket(&mut self, state: BucketResetState) {
        let key = state.key();
        if let Some(prev) = self.buckets.get(&key) {
            let mut merged = state;
            if merged.last_prewarmed_reset_epoch_ms.is_none() {
                merged.last_prewarmed_reset_epoch_ms = prev.last_prewarmed_reset_epoch_ms;
            }
            if merged.last_probe_at_epoch_ms.is_none() {
                merged.last_probe_at_epoch_ms = prev.last_probe_at_epoch_ms;
            }
            self.buckets.insert(key, merged);
        } else {
            self.buckets.insert(key, state);
        }
    }

    /// Sync all [`PlanQuotaBucket`] snapshots into the scheduler.
    pub fn sync_buckets(&mut self, buckets: &[PlanQuotaBucket], catalog: &ModelCatalog) {
        for b in buckets {
            self.upsert_bucket(BucketResetState::from_bucket(b, catalog));
        }
    }

    /// Handle a task hitting quota exhaustion on `(plan_id, bucket_id)`:
    ///
    /// 1. Updates the exhausted bucket's state and reset timestamp.
    /// 2. Checks whether `select_tiered_model` finds an immediate healthy fallback
    ///    on another plan/model (excluding the exhausted bucket).
    /// 3. If none exists, enqueues the task into `retry_plan` for reset-time probing
    ///    and automatic resumption.
    pub fn handle_exhaustion(
        &mut self,
        event: &ExhaustionEvent<'_>,
        catalog: &ModelCatalog,
        live_buckets: &[PlanQuotaBucket],
        policy: &TierSelectionPolicy,
        now_ms: u64,
    ) -> ExhaustionDisposition {
        let task_id = event.task_id.to_owned();
        let reason = event.reason.to_owned();
        let key = reset_key(event.exhausted_plan_id, Some(event.exhausted_bucket_id));
        let effective_reset = event
            .reset_at_epoch_ms
            .filter(|&ts| ts > now_ms)
            .unwrap_or_else(|| now_ms.saturating_add(self.config.fallback_reset_backoff_ms));

        if let Some(entry) = self.buckets.get_mut(&key) {
            entry.remaining_pct = 0.0;
            entry.reset_at_epoch_ms = Some(effective_reset);
            entry.window_active = true;
        }

        // Build an updated view of live buckets marking the just-exhausted bucket in cooldown.
        let mut adjusted = live_buckets.to_vec();
        for b in &mut adjusted {
            if reset_key(&b.plan_id, Some(&b.bucket_id)) == key {
                b.remaining_pct = 0.0;
                b.cooldown_until_epoch_ms = Some(effective_reset);
                b.reset_at_epoch_ms = Some(effective_reset);
            }
        }

        if let TierSelectionDecision::Selected { primary, reason: sel_reason, .. } =
            select_tiered_model(catalog, &adjusted, policy, now_ms)
        {
            return ExhaustionDisposition::ImmediateFallback(ScheduledQuotaAction::RequeueWithFallback {
                task_id,
                from_bucket_key: key,
                to_model_id: primary.model_id,
                to_plan_id: primary.plan_id,
                to_bucket_id: primary.bucket_id,
                to_harness: primary.harness,
                reason: sel_reason,
            });
        }

        // No healthy fallback anywhere -> enqueue deferred auto-retry waiting on earliest reset.
        let earliest_resume = adjusted
            .iter()
            .filter(|b| b.enabled)
            .filter_map(|b| b.reset_at_epoch_ms.or(b.cooldown_until_epoch_ms))
            .filter(|&ts| ts > now_ms)
            .min()
            .unwrap_or(effective_reset);

        self.enqueue_deferred_task(
            task_id.clone(),
            event.exhausted_plan_id.to_owned(),
            Some(event.exhausted_bucket_id.to_owned()),
            earliest_resume,
            reason,
        );

        ExhaustionDisposition::DeferredUntilReset { task_id, bucket_key: key, resume_at_epoch_ms: earliest_resume }
    }

    /// Register or update a deferred task awaiting quota reset.
    pub fn enqueue_deferred_task(
        &mut self,
        task_id: String,
        provider_id: String,
        slot_id: Option<String>,
        resume_at_epoch_ms: u64,
        reason: String,
    ) {
        if let Some(existing) = self.retry_plan.tasks.iter_mut().find(|t| t.task_id == task_id) {
            existing.provider_id = provider_id;
            existing.slot_id = slot_id;
            existing.resume_at_epoch_ms = resume_at_epoch_ms;
            existing.status = AutoRetryTaskStatus::WaitingReset;
            existing.last_reason = Some(reason);
            return;
        }
        const MAX_DEFERRED_TASKS: usize = 4096;
        if self.retry_plan.tasks.len() >= MAX_DEFERRED_TASKS {
            self.retry_plan.tasks.retain(|t| t.status == AutoRetryTaskStatus::WaitingReset);
            if self.retry_plan.tasks.len() >= MAX_DEFERRED_TASKS {
                if let Some((oldest_idx, _)) =
                    self.retry_plan.tasks.iter().enumerate().min_by_key(|(_, t)| t.resume_at_epoch_ms)
                {
                    self.retry_plan.tasks.remove(oldest_idx);
                }
            }
        }
        self.retry_plan.tasks.push(AutoRetryTaskEntry {
            task_id,
            provider_id,
            slot_id,
            resume_at_epoch_ms,
            last_probe_at_epoch_ms: None,
            probe_interval_ms: self.config.probe_interval_ms,
            retry_count: 0,
            max_retries: self.config.max_auto_retries,
            status: AutoRetryTaskStatus::WaitingReset,
            last_reason: Some(reason),
        });
    }

    /// Compute deterministic per-bucket jitter (`0..=max_jitter_ms`) to prevent synchronized thundering herds.
    #[must_use]
    pub fn bucket_jitter_ms(&self, bucket_key: &str) -> u64 {
        if self.config.max_jitter_ms == 0 {
            return 0;
        }
        let digest = Sha256::digest(bucket_key.as_bytes());
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        let modulus = u128::from(self.config.max_jitter_ms) + 1;
        (u128::from(u64::from_be_bytes(bytes)) % modulus) as u64
    }

    /// Evaluate all due recovery probes and reset-time prewarm pings at `now_ms`.
    ///
    /// Deduplicates probes per bucket and skips probing when an external coordinator
    /// holds an active lease on [`AutoRetryPlanState`].
    #[must_use]
    pub fn tick(&mut self, now_ms: u64) -> Vec<ScheduledQuotaAction> {
        let mut actions = Vec::new();
        let external_lease = is_external_lease_active(&self.retry_plan, now_ms);

        // 1. Collect due recovery probes grouped by canonical bucket key.
        let mut probed_keys: HashMap<String, Vec<String>> = HashMap::new();
        if !external_lease {
            for entry in &mut self.retry_plan.tasks {
                if !is_probe_due(entry, now_ms) {
                    continue;
                }
                let k = reset_key(&entry.provider_id, entry.slot_id.as_deref());
                if !self.buckets.contains_key(&k) {
                    continue;
                }
                entry.last_probe_at_epoch_ms = Some(now_ms);
                probed_keys.entry(k).or_default().push(entry.task_id.clone());
            }

            let mut sorted_keys: Vec<(String, Vec<String>)> = probed_keys.into_iter().collect();
            sorted_keys.sort_by(|a, b| a.0.cmp(&b.0));

            for (key, waiting_task_ids) in sorted_keys {
                if let Some(bucket) = self.buckets.get_mut(&key) {
                    bucket.last_probe_at_epoch_ms = Some(now_ms);
                    actions.push(ScheduledQuotaAction::ProbeRecovery {
                        plan_id: bucket.plan_id.clone(),
                        bucket_id: bucket.bucket_id.clone(),
                        harness: bucket.harness.clone(),
                        ping_model: bucket.ping_model.clone(),
                        waiting_task_ids,
                    });
                }
            }
        }

        // 2. Schedule reset-time prewarm pings for rolling windows whose reset boundary just passed
        //    (or entered `pre_reset_lead_ms` before a scheduled reset) and aren't already being probed.
        if self.config.prewarm_enabled {
            let probe_targets: Vec<String> = actions
                .iter()
                .filter_map(|a| match a {
                    ScheduledQuotaAction::ProbeRecovery { plan_id, bucket_id, .. } => {
                        Some(reset_key(plan_id, Some(bucket_id)))
                    }
                    _ => None,
                })
                .collect();

            let keys: Vec<String> = self.buckets.keys().cloned().collect();
            for key in keys {
                if probe_targets.contains(&key) {
                    continue;
                }
                let jitter = self.bucket_jitter_ms(&key);
                let Some(bucket) = self.buckets.get(&key) else {
                    continue;
                };
                if !bucket.prewarm_enabled || bucket.ping_model.is_empty() {
                    continue;
                }
                let Some(reset_at) = bucket.reset_at_epoch_ms else {
                    continue;
                };
                if bucket.last_prewarmed_reset_epoch_ms == Some(reset_at) {
                    continue;
                }

                let fire_at = if self.config.pre_reset_lead_ms > 0 {
                    reset_at.saturating_sub(self.config.pre_reset_lead_ms).saturating_add(jitter)
                } else {
                    reset_at.saturating_add(self.config.post_reset_prewarm_delay_ms).saturating_add(jitter)
                };

                if now_ms >= fire_at {
                    actions.push(ScheduledQuotaAction::PrewarmWindow {
                        plan_id: bucket.plan_id.clone(),
                        bucket_id: bucket.bucket_id.clone(),
                        harness: bucket.harness.clone(),
                        ping_model: bucket.ping_model.clone(),
                        trigger_reset_at_ms: reset_at,
                        reason: format!(
                            "reset boundary {} reached (jitter={}ms); prewarming next rolling window",
                            reset_at, jitter
                        ),
                    });
                }
            }
        }

        actions
    }

    /// Record that a prewarm ping succeeded at `now_ms`, advancing the bucket's next predicted reset boundary.
    pub fn record_prewarm_sent(&mut self, plan_id: &str, bucket_id: &str, trigger_reset_at_ms: u64, now_ms: u64) {
        let key = reset_key(plan_id, Some(bucket_id));
        if let Some(bucket) = self.buckets.get_mut(&key) {
            bucket.last_prewarmed_reset_epoch_ms = Some(trigger_reset_at_ms);
            bucket.window_active = true;
            bucket.remaining_pct = 100.0;
            bucket.consecutive_probe_failures = 0;
            if let Some(dur) = bucket.window_duration_ms {
                bucket.reset_at_epoch_ms = Some(now_ms.saturating_add(dur));
            }
        }
    }

    /// Apply a recovery [`ProbeEvaluation`] for `(plan_id, bucket_id)` and emit any
    /// [`ScheduledQuotaAction::ResumeTask`] actions ready to execute immediately.
    pub fn apply_probe_result(
        &mut self,
        plan_id: &str,
        bucket_id: &str,
        evaluation: ProbeEvaluation,
        now_ms: u64,
    ) -> Vec<ScheduledQuotaAction> {
        let key = reset_key(plan_id, Some(bucket_id));
        let mut actions = Vec::new();

        match evaluation {
            ProbeEvaluation::QuotaAvailable => {
                if let Some(bucket) = self.buckets.get_mut(&key) {
                    bucket.remaining_pct = 100.0;
                    bucket.consecutive_probe_failures = 0;
                    bucket.window_active = true;
                    if let Some(dur) = bucket.window_duration_ms {
                        bucket.reset_at_epoch_ms = Some(now_ms.saturating_add(dur));
                    }
                }
                for entry in &mut self.retry_plan.tasks {
                    if entry.status != AutoRetryTaskStatus::WaitingReset {
                        continue;
                    }
                    if reset_key(&entry.provider_id, entry.slot_id.as_deref()) != key {
                        continue;
                    }
                    entry.retry_count = entry.retry_count.saturating_add(1);
                    entry.status = AutoRetryTaskStatus::ReadyToResume;
                    entry.last_reason = Some("quota probe confirmed capacity available".into());
                    actions.push(ScheduledQuotaAction::ResumeTask {
                        task_id: entry.task_id.clone(),
                        plan_id: plan_id.to_owned(),
                        bucket_id: bucket_id.to_owned(),
                        attempt: entry.retry_count,
                    });
                }
            }
            ProbeEvaluation::StillExhausted { next_retry_at_epoch_ms, reason } => {
                if let Some(bucket) = self.buckets.get_mut(&key) {
                    bucket.remaining_pct = 0.0;
                    bucket.reset_at_epoch_ms = Some(next_retry_at_epoch_ms);
                    bucket.consecutive_probe_failures = bucket.consecutive_probe_failures.saturating_add(1);
                }
                for entry in &mut self.retry_plan.tasks {
                    if entry.status != AutoRetryTaskStatus::WaitingReset {
                        continue;
                    }
                    if reset_key(&entry.provider_id, entry.slot_id.as_deref()) != key {
                        continue;
                    }
                    entry.retry_count = entry.retry_count.saturating_add(1);
                    entry.resume_at_epoch_ms = next_retry_at_epoch_ms;
                    entry.last_reason = Some(reason.clone());
                    if entry.max_retries > 0 && entry.retry_count >= entry.max_retries {
                        entry.status = AutoRetryTaskStatus::Abandoned;
                    }
                }
            }
            ProbeEvaluation::TransientProbeError { backoff_ms, reason } => {
                if let Some(bucket) = self.buckets.get_mut(&key) {
                    bucket.consecutive_probe_failures = bucket.consecutive_probe_failures.saturating_add(1);
                }
                let next_at = now_ms.saturating_add(backoff_ms.max(5_000));
                for entry in &mut self.retry_plan.tasks {
                    if entry.status != AutoRetryTaskStatus::WaitingReset {
                        continue;
                    }
                    if reset_key(&entry.provider_id, entry.slot_id.as_deref()) != key {
                        continue;
                    }
                    entry.resume_at_epoch_ms = entry.resume_at_epoch_ms.max(next_at);
                    entry.last_reason = Some(reason.clone());
                }
            }
        }

        actions
    }

    /// Mark a resumed task as dispatched.
    pub fn mark_task_resumed(&mut self, task_id: &str) {
        if let Some(entry) = self.retry_plan.tasks.iter_mut().find(|t| t.task_id == task_id) {
            entry.status = AutoRetryTaskStatus::Resumed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_retry::evaluate_probe_text;
    use crate::model_tiers::{ModelSpec, ModelTier, TierFallbackDirection, TierScoreThresholds};
    use agent_swarm_core::PayerMode;

    fn sample_catalog() -> ModelCatalog {
        ModelCatalog {
            source: "test-catalog".into(),
            thresholds: TierScoreThresholds::default(),
            models: vec![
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
            ],
        }
    }

    fn sample_buckets(now: u64) -> Vec<PlanQuotaBucket> {
        vec![
            PlanQuotaBucket {
                plan_id: "plan-alpha".into(),
                bucket_id: "bucket-gamma".into(),
                harness: HarnessKind::AcpV1,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-n-high".into(), "model-n-medium".into()],
                remaining_pct: 50.0,
                reset_at_epoch_ms: Some(now + 60_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 4,
                enabled: true,
                cost_multiplier: 1.0,
            },
            PlanQuotaBucket {
                plan_id: "plan-shared".into(),
                bucket_id: "bucket-shared".into(),
                harness: HarnessKind::Codex,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-a-high".into(), "model-s-high".into(), "model-l-max".into()],
                remaining_pct: 70.0,
                reset_at_epoch_ms: Some(now + 120_000),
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
    fn immediate_cross_plan_fallback_when_sibling_bucket_is_healthy() {
        let now = 1_765_000_000_000;
        let cat = sample_catalog();
        let buckets = sample_buckets(now);
        let mut sched = QuotaResetScheduler::new(ResetPrewarmConfig::default());
        sched.sync_buckets(&buckets, &cat);

        let policy = TierSelectionPolicy {
            target_tier: ModelTier::L3,
            fallback: TierFallbackDirection::Strict,
            ..Default::default()
        };

        // bucket-shared exhausts -> immediately falls back to model-n-high without waiting for reset.
        let disp = sched.handle_exhaustion(
            &ExhaustionEvent {
                task_id: "task-1",
                exhausted_plan_id: "plan-shared",
                exhausted_bucket_id: "bucket-shared",
                reset_at_epoch_ms: Some(now + 300_000),
                reason: "429 quota reached",
            },
            &cat,
            &buckets,
            &policy,
            now,
        );
        match disp {
            ExhaustionDisposition::ImmediateFallback(ScheduledQuotaAction::RequeueWithFallback {
                task_id,
                to_model_id,
                to_plan_id,
                ..
            }) => {
                assert_eq!(task_id, "task-1");
                assert_eq!(to_model_id, "model-n-high");
                assert_eq!(to_plan_id, "plan-alpha");
            }
            other => panic!("expected ImmediateFallback, got {other:?}"),
        }
    }

    #[test]
    fn deferred_probe_resume_and_reset_time_prewarm_lifecycle() {
        let now = 1_765_000_000_000;
        let cat = sample_catalog();
        let mut buckets = sample_buckets(now);
        buckets[0].remaining_pct = 0.0;
        buckets[1].remaining_pct = 0.0;
        buckets[0].reset_at_epoch_ms = Some(now + 60_000);
        buckets[1].reset_at_epoch_ms = Some(now + 120_000);

        let cfg = ResetPrewarmConfig {
            max_jitter_ms: 0,
            post_reset_prewarm_delay_ms: 5_000,
            ..ResetPrewarmConfig::default()
        };
        let mut sched = QuotaResetScheduler::new(cfg);
        sched.sync_buckets(&buckets, &cat);

        let policy = TierSelectionPolicy {
            target_tier: ModelTier::L3,
            fallback: TierFallbackDirection::Strict,
            ..Default::default()
        };

        let disp = sched.handle_exhaustion(
            &ExhaustionEvent {
                task_id: "task-42",
                exhausted_plan_id: "plan-alpha",
                exhausted_bucket_id: "bucket-gamma",
                reset_at_epoch_ms: Some(now + 60_000),
                reason: "quota exhausted",
            },
            &cat,
            &buckets,
            &policy,
            now,
        );
        assert!(matches!(
            disp,
            ExhaustionDisposition::DeferredUntilReset { resume_at_epoch_ms, .. } if resume_at_epoch_ms == now + 60_000
        ));

        // Before reset: nothing due.
        assert!(sched.tick(now + 59_999).is_empty());

        // At reset boundary: emits a deduplicated ProbeRecovery for plan-alpha::bucket-gamma.
        let actions = sched.tick(now + 60_000);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            &actions[0],
            ScheduledQuotaAction::ProbeRecovery { plan_id, bucket_id, waiting_task_ids, .. }
            if plan_id == "plan-alpha" && bucket_id == "bucket-gamma" && waiting_task_ids == &vec!["task-42".to_string()]
        ));

        // Probe succeeds -> emits ResumeTask and resets next rolling window boundary.
        let eval = evaluate_probe_text(true, "ok", now + 60_100);
        let resumed = sched.apply_probe_result("plan-alpha", "bucket-gamma", eval, now + 60_100);
        assert_eq!(resumed.len(), 1);
        assert!(
            matches!(&resumed[0], ScheduledQuotaAction::ResumeTask { task_id, attempt: 1, .. } if task_id == "task-42")
        );
        sched.mark_task_resumed("task-42");

        // When plan-shared::bucket-shared hits reset + delay (no waiting task): emits PrewarmWindow ping using cheapest model!
        let prewarm_actions = sched.tick(now + 125_000);
        assert_eq!(prewarm_actions.len(), 1);
        match &prewarm_actions[0] {
            ScheduledQuotaAction::PrewarmWindow { plan_id, bucket_id, ping_model, trigger_reset_at_ms, .. } => {
                assert_eq!(plan_id, "plan-shared");
                assert_eq!(bucket_id, "bucket-shared");
                assert_eq!(ping_model, "model-l-max");
                assert_eq!(*trigger_reset_at_ms, now + 120_000);
                sched.record_prewarm_sent(plan_id, bucket_id, *trigger_reset_at_ms, now + 125_000);
            }
            other => panic!("expected PrewarmWindow, got {other:?}"),
        }

        // Duplicate prewarm for the same reset boundary must not fire again.
        assert!(sched.tick(now + 126_000).is_empty());
    }
}
