//! Intelligence-indexed 4-tier model catalog (`L1`..`L4`), lowest-cost-first
//! within-tier sorting, and multi-plan 100% quota utilization routing.
//!
//! Models are categorized into four capability tiers (`L4` peak frontier,
//! `L3` high-reasoning architecture/review, `L2` capable execution/coding,
//! `L1` fast triage/bulk) using configurable score thresholds derived from
//! the Artificial Analysis Intelligence Index (or any operator-supplied
//! benchmark catalog). Within each tier, models are sorted by lowest cost
//! first, with optional pre-reset burst promotion so subscription plans
//! (e.g. multi-bucket plans and shared-bucket plans) reach ~100% quota
//! utilization without wasting expiring allowance.

use agent_swarm_core::{HarnessKind, PayerMode};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

/// Four-level model capability tier ordered from lightest (`L1`) to peak (`L4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Lightweight / fast triage, summarization, boilerplate, and bulk checks.
    L1 = 1,
    /// Capable daily coding, execution, refactoring, and test authoring.
    L2 = 2,
    /// High-reasoning architecture, code review, debugging, and synthesis.
    L3 = 3,
    /// Peak frontier planning, deep research, hardest debugging, and critical review.
    L4 = 4,
}

impl ModelTier {
    /// All four tiers ordered from highest (`L4`) to lowest (`L1`).
    pub const ALL_DESC: [ModelTier; 4] = [ModelTier::L4, ModelTier::L3, ModelTier::L2, ModelTier::L1];

    /// All four tiers ordered from lowest (`L1`) to highest (`L4`).
    pub const ALL_ASC: [ModelTier; 4] = [ModelTier::L1, ModelTier::L2, ModelTier::L3, ModelTier::L4];

    /// Next lower capability tier, if any.
    #[must_use]
    pub const fn step_down(self) -> Option<ModelTier> {
        match self {
            ModelTier::L4 => Some(ModelTier::L3),
            ModelTier::L3 => Some(ModelTier::L2),
            ModelTier::L2 => Some(ModelTier::L1),
            ModelTier::L1 => None,
        }
    }

    /// Next higher capability tier, if any.
    #[must_use]
    pub const fn step_up(self) -> Option<ModelTier> {
        match self {
            ModelTier::L1 => Some(ModelTier::L2),
            ModelTier::L2 => Some(ModelTier::L3),
            ModelTier::L3 => Some(ModelTier::L4),
            ModelTier::L4 => None,
        }
    }

    /// Short canonical label (`"l1"`..`"l4"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ModelTier::L1 => "l1",
            ModelTier::L2 => "l2",
            ModelTier::L3 => "l3",
            ModelTier::L4 => "l4",
        }
    }
}

/// Configurable score cutoffs mapping a continuous intelligence index score
/// (0..=100) into [`ModelTier`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct TierScoreThresholds {
    /// Minimum score for `L4` (peak frontier).
    pub l4_min_score: f64,
    /// Minimum score for `L3` (high-reasoning planning/review).
    pub l3_min_score: f64,
    /// Minimum score for `L2` (capable execution/coding).
    pub l2_min_score: f64,
}

impl Default for TierScoreThresholds {
    fn default() -> Self {
        Self { l4_min_score: 60.0, l3_min_score: 50.0, l2_min_score: 35.0 }
    }
}

impl TierScoreThresholds {
    /// Categorize `score` into [`ModelTier`].
    #[must_use]
    pub fn classify(&self, score: f64) -> ModelTier {
        if score >= self.l4_min_score {
            ModelTier::L4
        } else if score >= self.l3_min_score {
            ModelTier::L3
        } else if score >= self.l2_min_score {
            ModelTier::L2
        } else {
            ModelTier::L1
        }
    }
}

/// Cost metric used to sort models lowest-cost-first within each tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelCostBasis {
    /// Artificial Analysis standard 3:1 blended price per 1M tokens: `(3 * input + output) / 4`.
    #[default]
    BlendedPerMillionTokens,
    /// Estimated total USD cost per benchmark task (accounts for reasoning token verbosity).
    EstimatedCostPerTaskUsd,
}

/// Catalog entry for a concrete model (including its reasoning effort variant).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    /// Canonical model identifier (e.g. `model-a-high`, `model-b-max`).
    pub model_id: String,
    /// Provider or model family tag (e.g. `family-alpha`, `family-beta`, `family-gamma`) used for cross-family review diversity.
    pub family: String,
    /// Optional aliases accepted when resolving user or provider model identifiers.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Composite intelligence score (e.g. Artificial Analysis Intelligence Index v5, 0..=100).
    pub intelligence_score: f64,
    /// API input price in USD per 1M tokens.
    pub input_usd_per_m: f64,
    /// API output price in USD per 1M tokens.
    pub output_usd_per_m: f64,
    /// Optional estimated USD cost per representative reasoning task (accounts for thinking tokens).
    #[serde(default)]
    pub est_cost_per_task_usd: Option<f64>,
    /// Optional explicit tier override bypassing score thresholds.
    #[serde(default)]
    pub tier_override: Option<ModelTier>,
    /// Reasoning effort label forwarded to the harness (`low`, `medium`, `high`, `xhigh`, `max`).
    #[serde(default)]
    pub reasoning_effort: Option<String>,
}

impl ModelSpec {
    /// Standard 3:1 blended USD cost per 1M tokens.
    #[must_use]
    pub fn blended_usd_per_m(&self) -> f64 {
        ((3.0 * self.input_usd_per_m.max(0.0)) + self.output_usd_per_m.max(0.0)) / 4.0
    }

    /// Numeric cost metric under `basis`.
    #[must_use]
    pub fn sort_cost(&self, basis: ModelCostBasis) -> f64 {
        match basis {
            ModelCostBasis::BlendedPerMillionTokens => self.blended_usd_per_m(),
            ModelCostBasis::EstimatedCostPerTaskUsd => {
                self.est_cost_per_task_usd.unwrap_or_else(|| self.blended_usd_per_m())
            }
        }
    }

    /// Return `true` when `needle` matches `model_id` or any configured alias (case-insensitive).
    #[must_use]
    pub fn matches_id(&self, needle: &str) -> bool {
        let q = needle.trim();
        self.model_id.eq_ignore_ascii_case(q) || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(q))
    }
}

/// Config-as-code model catalog with score thresholds and cost-sorted tier lookups.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelCatalog {
    /// Human-readable catalog source/version tag (e.g. `operator-catalog`, `custom`).
    #[serde(default = "default_catalog_source")]
    pub source: String,
    /// Score cutoffs for `L4` / `L3` / `L2` / `L1`.
    #[serde(default)]
    pub thresholds: TierScoreThresholds,
    /// Registered models.
    #[serde(default)]
    pub models: Vec<ModelSpec>,
}

fn default_catalog_source() -> String {
    "custom".into()
}

impl Default for ModelCatalog {
    fn default() -> Self {
        Self::empty()
    }
}

impl ModelCatalog {
    /// Empty catalog; models are populated at runtime from `daemon.json` `model_tiering.catalog`.
    #[must_use]
    pub fn empty() -> Self {
        Self { source: default_catalog_source(), thresholds: TierScoreThresholds::default(), models: Vec::new() }
    }

    /// Resolve the tier of `spec` (explicit `tier_override` wins over score classification).
    #[must_use]
    pub fn tier_of(&self, spec: &ModelSpec) -> ModelTier {
        spec.tier_override.unwrap_or_else(|| self.thresholds.classify(spec.intelligence_score))
    }

    /// Look up a model by exact `model_id` or alias (case-insensitive).
    #[must_use]
    pub fn find(&self, model_id_or_alias: &str) -> Option<&ModelSpec> {
        self.models.iter().find(|m| m.matches_id(model_id_or_alias))
    }

    /// Upsert a model specification (replacing any existing entry with the same canonical `model_id`).
    pub fn upsert(&mut self, spec: ModelSpec) {
        if let Some(existing) = self.models.iter_mut().find(|m| m.model_id.eq_ignore_ascii_case(&spec.model_id)) {
            *existing = spec;
        } else {
            self.models.push(spec);
        }
    }

    /// Return all models in `tier` sorted strictly by **lowest cost first**,
    /// tie-breaking by highest `intelligence_score` then lexicographical `model_id`.
    #[must_use]
    pub fn models_in_tier(&self, tier: ModelTier, basis: ModelCostBasis) -> Vec<&ModelSpec> {
        let mut out: Vec<&ModelSpec> = self.models.iter().filter(|m| self.tier_of(m) == tier).collect();
        out.sort_by(|a, b| compare_models_by_cost(a, b, basis));
        out
    }

    /// Return all four tiers grouped in a deterministic map, each sorted lowest-cost-first.
    #[must_use]
    pub fn grouped_by_tier(&self, basis: ModelCostBasis) -> BTreeMap<ModelTier, Vec<&ModelSpec>> {
        let mut map = BTreeMap::new();
        for tier in ModelTier::ALL_DESC {
            map.insert(tier, self.models_in_tier(tier, basis));
        }
        map
    }
}

fn compare_models_by_cost(a: &ModelSpec, b: &ModelSpec, basis: ModelCostBasis) -> Ordering {
    a.sort_cost(basis)
        .partial_cmp(&b.sort_cost(basis))
        .unwrap_or(Ordering::Equal)
        .then_with(|| b.intelligence_score.partial_cmp(&a.intelligence_score).unwrap_or(Ordering::Equal))
        .then_with(|| a.model_id.cmp(&b.model_id))
}

/// Live quota snapshot for a single subscription or API plan bucket.
///
/// A plan can have either:
/// - **Per-family buckets** (e.g. separate buckets for `bucket-beta`, `bucket-gamma-1`, and `bucket-gamma-2` under one subscription plan), or
/// - **Shared multi-model buckets** (e.g. one `bucket-shared` bucket shared across `model-a`, `model-s`, and `model-l`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanQuotaBucket {
    /// Subscription or API plan identifier (e.g. `plan-alpha`, `plan-shared`).
    pub plan_id: String,
    /// Quota bucket identifier unique within `plan_id` (e.g. `bucket-beta`, `bucket-gamma-1`, `bucket-shared`).
    pub bucket_id: String,
    /// Harness executing requests against this bucket.
    pub harness: HarnessKind,
    /// Payer classification (`NativeSubscription`, `ByokApi`, `ManagedApi`, `Local`).
    #[serde(default)]
    pub payer: PayerMode,
    /// Model IDs (or aliases matching [`ModelCatalog`]) served by this bucket.
    pub models: Vec<String>,
    /// Remaining quota percentage (`0.0..=100.0`).
    pub remaining_pct: f64,
    /// Predicted reset timestamp (ms since Unix epoch), if known.
    #[serde(default)]
    pub reset_at_epoch_ms: Option<u64>,
    /// Rolling or fixed quota window duration in milliseconds (e.g. `18_000_000` for 5h).
    #[serde(default)]
    pub window_duration_ms: Option<u64>,
    /// Explicit cooldown expiry timestamp (ms since Unix epoch) after a 429/exhaustion event.
    #[serde(default)]
    pub cooldown_until_epoch_ms: Option<u64>,
    /// Number of active concurrent sessions currently consuming this bucket.
    #[serde(default)]
    pub active_sessions: u32,
    /// Optional concurrency ceiling (`0` = unlimited).
    #[serde(default)]
    pub max_concurrent: u32,
    /// Whether this bucket is enabled for routing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional operator multiplier applied to catalog cost (`1.0` = catalog cost; `< 1.0` favors this bucket).
    #[serde(default = "default_one_f64")]
    pub cost_multiplier: f64,
}

fn default_true() -> bool {
    true
}

fn default_one_f64() -> f64 {
    1.0
}

impl PlanQuotaBucket {
    /// Canonical composite key `<plan_id>::<bucket_id>`.
    #[must_use]
    pub fn composite_key(&self) -> String {
        format!("{}::{}", self.plan_id.trim(), self.bucket_id.trim())
    }

    /// Return `true` when this bucket is cooling down at `now_ms`.
    #[must_use]
    pub fn is_in_cooldown(&self, now_ms: u64) -> bool {
        self.cooldown_until_epoch_ms.is_some_and(|until| now_ms < until)
    }

    /// Return `true` when concurrency has reached `max_concurrent`.
    #[must_use]
    pub fn is_at_concurrency_cap(&self) -> bool {
        self.max_concurrent > 0 && self.active_sessions >= self.max_concurrent
    }

    /// Remaining milliseconds until `reset_at_epoch_ms`, or `None` if unknown or already past.
    #[must_use]
    pub fn ms_until_reset(&self, now_ms: u64) -> Option<u64> {
        self.reset_at_epoch_ms.map(|r| r.saturating_sub(now_ms))
    }

    /// Return `true` when this bucket has remaining quota expiring within `burst_window_ms`.
    #[must_use]
    pub fn is_expiring_soon(&self, now_ms: u64, burst_window_ms: u64) -> bool {
        self.remaining_pct > 0.0 && self.ms_until_reset(now_ms).is_some_and(|ms| ms <= burst_window_ms)
    }
}

/// Cross-tier fallback direction when the target tier has zero healthy quota.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierFallbackDirection {
    /// Stay strictly within `target_tier`.
    Strict,
    /// Step downward (`L4 -> L3 -> L2 -> L1`).
    #[default]
    DownOnly,
    /// Step upward first (`L2 -> L3 -> L4`), then downward (`L1`), maximizing utilization of spare high-tier quota.
    UpThenDown,
    /// Step downward first, then upward if lower tiers are also exhausted.
    DownThenUp,
    /// Step upward only (`L1 -> L2 -> L3 -> L4`).
    UpOnly,
}

impl TierFallbackDirection {
    /// Ordered sequence of tiers to try starting from `target`.
    #[must_use]
    pub fn tier_search_order(self, target: ModelTier) -> Vec<ModelTier> {
        let mut order = vec![target];
        let push_down = |out: &mut Vec<ModelTier>| {
            let mut cur = target;
            while let Some(next) = cur.step_down() {
                out.push(next);
                cur = next;
            }
        };
        let push_up = |out: &mut Vec<ModelTier>| {
            let mut cur = target;
            while let Some(next) = cur.step_up() {
                out.push(next);
                cur = next;
            }
        };
        match self {
            TierFallbackDirection::Strict => {}
            TierFallbackDirection::DownOnly => push_down(&mut order),
            TierFallbackDirection::UpOnly => push_up(&mut order),
            TierFallbackDirection::UpThenDown => {
                push_up(&mut order);
                push_down(&mut order);
            }
            TierFallbackDirection::DownThenUp => {
                push_down(&mut order);
                push_up(&mut order);
            }
        }
        order
    }
}

/// Strategy for ordering eligible `(model, bucket)` pairs inside a tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierRoutingStrategy {
    /// Strictly lowest cost first inside the tier (spills across plans automatically as buckets drain).
    #[default]
    LowestCostFirst,
    /// Prioritize buckets whose quota window is expiring soon so included allowance reaches ~100% before reset,
    /// then lowest cost first.
    LowestCostWithPreResetBurst,
    /// Maximize total utilization across all subscription plans: expiring buckets first, then highest unused
    /// percentage per remaining window time, then lowest cost.
    MaximizePlanUtilization,
}

/// Policy controlling how [`select_tiered_model`] picks a concrete model & quota bucket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TierSelectionPolicy {
    /// Desired capability tier.
    pub target_tier: ModelTier,
    /// Minimum remaining percentage required (`default = 1.0`, allowing ~99-100% drain).
    #[serde(default = "default_min_remaining_pct")]
    pub min_remaining_pct: f64,
    /// Fallback search direction when `target_tier` has no healthy quota.
    #[serde(default)]
    pub fallback: TierFallbackDirection,
    /// Within-tier ranking strategy.
    #[serde(default)]
    pub strategy: TierRoutingStrategy,
    /// Cost metric used for lowest-cost-first sorting.
    #[serde(default)]
    pub cost_basis: ModelCostBasis,
    /// Window before reset during which a bucket is considered expiring-soon (default 2 hours).
    #[serde(default = "default_burst_window_ms")]
    pub pre_reset_burst_window_ms: u64,
    /// Prefer included subscription/local buckets over pay-as-you-go API buckets before paying marginal token fees.
    #[serde(default = "default_true")]
    pub prefer_subscription_over_payg: bool,
    /// Optional model family to avoid (e.g. reviewer avoids the executor's family for cross-family diversity).
    #[serde(default)]
    pub avoid_family: Option<String>,
}

fn default_min_remaining_pct() -> f64 {
    1.0
}

fn default_burst_window_ms() -> u64 {
    2 * 60 * 60 * 1_000
}

impl Default for TierSelectionPolicy {
    fn default() -> Self {
        Self {
            target_tier: ModelTier::L2,
            min_remaining_pct: default_min_remaining_pct(),
            fallback: TierFallbackDirection::DownOnly,
            strategy: TierRoutingStrategy::LowestCostFirst,
            cost_basis: ModelCostBasis::BlendedPerMillionTokens,
            pre_reset_burst_window_ms: default_burst_window_ms(),
            prefer_subscription_over_payg: true,
            avoid_family: None,
        }
    }
}

/// One resolved candidate `(model, bucket)` assignment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TieredModelCandidate {
    /// Canonical model ID from [`ModelCatalog`].
    pub model_id: String,
    /// Model family (`family-alpha`, `family-beta`, `family-gamma`, ...).
    pub family: String,
    /// Classified tier (`L1`..`L4`).
    pub tier: ModelTier,
    /// Intelligence index score.
    pub intelligence_score: f64,
    /// Effective sort cost (catalog cost * `bucket.cost_multiplier`).
    pub effective_cost: f64,
    /// Subscription/API plan ID.
    pub plan_id: String,
    /// Bucket ID within the plan.
    pub bucket_id: String,
    /// Harness executing the model.
    pub harness: HarnessKind,
    /// Payer mode of the bucket.
    pub payer: PayerMode,
    /// Bucket remaining quota percentage at selection time.
    pub remaining_pct: f64,
    /// Optional reasoning effort hint.
    pub reasoning_effort: Option<String>,
    /// Optional reset timestamp (ms since Unix epoch).
    pub reset_at_epoch_ms: Option<u64>,
}

/// Output of [`select_tiered_model`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TierSelectionDecision {
    /// A healthy model & quota bucket was selected, plus ordered backup candidates for auto-retry.
    Selected {
        /// Primary choice.
        primary: TieredModelCandidate,
        /// Remaining ranked candidates across eligible tiers/plans for immediate auto-retry on failure.
        fallbacks: Vec<TieredModelCandidate>,
        /// Human-readable rationale for telemetry/debugging.
        reason: String,
    },
    /// Every eligible model across all permitted tiers and plans is exhausted or cooling down.
    AllExhausted {
        /// Earliest predicted reset/cooldown expiry across exhausted eligible buckets (ms since Unix epoch).
        earliest_reset_at_epoch_ms: Option<u64>,
        /// Bucket composite keys (`<plan_id>::<bucket_id>`) that were eligible by tier but out of quota.
        exhausted_buckets: Vec<String>,
        /// Recommended delay in ms before probing/retrying.
        recommended_retry_after_ms: u64,
    },
}

fn is_included_payer(payer: PayerMode) -> bool {
    matches!(payer, PayerMode::NativeSubscription | PayerMode::Local)
}

fn burn_urgency(bucket: &PlanQuotaBucket, now_ms: u64) -> f64 {
    let rem = bucket.remaining_pct.clamp(0.0, 100.0);
    if rem <= 0.0 {
        return 0.0;
    }
    match bucket.ms_until_reset(now_ms) {
        Some(ms) => {
            let hours_left = (ms as f64 / 3_600_000.0).max(0.05);
            rem / hours_left
        }
        None => rem * 0.01,
    }
}

/// Deterministically select the best `(model, plan, bucket)` for `policy` at `now_ms`.
#[must_use]
pub fn select_tiered_model(
    catalog: &ModelCatalog,
    buckets: &[PlanQuotaBucket],
    policy: &TierSelectionPolicy,
    now_ms: u64,
) -> TierSelectionDecision {
    let search_tiers = policy.fallback.tier_search_order(policy.target_tier);
    let mut ranked: Vec<TieredModelCandidate> = Vec::new();
    let mut exhausted_buckets: Vec<String> = Vec::new();
    let mut earliest_reset: Option<u64> = None;

    for (tier_rank, &tier) in search_tiers.iter().enumerate() {
        let mut tier_candidates: Vec<(bool, f64, bool, TieredModelCandidate)> = Vec::new();

        for bucket in buckets.iter().filter(|b| b.enabled) {
            let mut bucket_serves_tier = false;
            for raw_model in &bucket.models {
                let Some(spec) = catalog.find(raw_model) else {
                    continue;
                };
                if catalog.tier_of(spec) != tier {
                    continue;
                }
                bucket_serves_tier = true;

                let healthy = bucket.remaining_pct >= policy.min_remaining_pct
                    && !bucket.is_in_cooldown(now_ms)
                    && !bucket.is_at_concurrency_cap();
                if !healthy {
                    continue;
                }

                let mult = if bucket.cost_multiplier.is_finite() && bucket.cost_multiplier >= 0.0 {
                    bucket.cost_multiplier
                } else {
                    1.0
                };
                let effective_cost = spec.sort_cost(policy.cost_basis) * mult;
                let expiring = bucket.is_expiring_soon(now_ms, policy.pre_reset_burst_window_ms);
                let urgency = burn_urgency(bucket, now_ms);
                let avoided = policy.avoid_family.as_deref().is_some_and(|f| spec.family.eq_ignore_ascii_case(f));

                tier_candidates.push((
                    expiring,
                    urgency,
                    avoided,
                    TieredModelCandidate {
                        model_id: spec.model_id.clone(),
                        family: spec.family.clone(),
                        tier,
                        intelligence_score: spec.intelligence_score,
                        effective_cost,
                        plan_id: bucket.plan_id.clone(),
                        bucket_id: bucket.bucket_id.clone(),
                        harness: bucket.harness.clone(),
                        payer: bucket.payer,
                        remaining_pct: bucket.remaining_pct,
                        reasoning_effort: spec.reasoning_effort.clone(),
                        reset_at_epoch_ms: bucket.reset_at_epoch_ms,
                    },
                ));
            }

            if bucket_serves_tier && (bucket.remaining_pct < policy.min_remaining_pct || bucket.is_in_cooldown(now_ms))
            {
                let key = bucket.composite_key();
                if !exhausted_buckets.contains(&key) {
                    exhausted_buckets.push(key);
                }
                for ts in [bucket.cooldown_until_epoch_ms, bucket.reset_at_epoch_ms].into_iter().flatten() {
                    if ts > now_ms {
                        earliest_reset = Some(earliest_reset.map_or(ts, |cur| cur.min(ts)));
                    }
                }
            }
        }

        // Deduplicate by (model_id, plan_id, bucket_id) before sorting.
        tier_candidates.sort_by(|a, b| {
            // 1. Cross-family diversity preference (if caller asked to avoid a family, prefer non-avoided first).
            a.2.cmp(&b.2)
                // 2. Prefer included subscription/local quota over PAYG when enabled.
                .then_with(|| {
                    if policy.prefer_subscription_over_payg {
                        is_included_payer(b.3.payer).cmp(&is_included_payer(a.3.payer))
                    } else {
                        Ordering::Equal
                    }
                })
                // 3. Apply within-tier routing strategy.
                .then_with(|| match policy.strategy {
                    TierRoutingStrategy::LowestCostFirst => {
                        a.3.effective_cost
                            .partial_cmp(&b.3.effective_cost)
                            .unwrap_or(Ordering::Equal)
                            .then_with(|| b.3.remaining_pct.partial_cmp(&a.3.remaining_pct).unwrap_or(Ordering::Equal))
                    }
                    TierRoutingStrategy::LowestCostWithPreResetBurst => b
                        .0
                        .cmp(&a.0)
                        .then_with(|| a.3.effective_cost.partial_cmp(&b.3.effective_cost).unwrap_or(Ordering::Equal))
                        .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal)),
                    TierRoutingStrategy::MaximizePlanUtilization => {
                        b.0.cmp(&a.0).then_with(|| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal)).then_with(|| {
                            a.3.effective_cost.partial_cmp(&b.3.effective_cost).unwrap_or(Ordering::Equal)
                        })
                    }
                })
                // 4. Tie-break by higher intelligence score, then stable IDs.
                .then_with(|| b.3.intelligence_score.partial_cmp(&a.3.intelligence_score).unwrap_or(Ordering::Equal))
                .then_with(|| a.3.model_id.cmp(&b.3.model_id))
                .then_with(|| a.3.plan_id.cmp(&b.3.plan_id))
                .then_with(|| a.3.bucket_id.cmp(&b.3.bucket_id))
        });

        let mut seen = HashMap::<(String, String, String), ()>::new();
        for (_, _, _, cand) in tier_candidates {
            let k = (cand.model_id.clone(), cand.plan_id.clone(), cand.bucket_id.clone());
            if seen.insert(k, ()).is_none() {
                ranked.push(cand);
            }
        }

        // Preserve strict tier order: if we already have candidates in higher-priority tiers, keep collecting
        // remaining tiers solely as fallback candidates.
        let _ = tier_rank;
    }

    if let Some((primary, rest)) = ranked.split_first() {
        let reason = if primary.tier == policy.target_tier {
            format!(
                "selected {} ({}::{}) in target tier {} via {:?} (cost={:.2}, remaining={:.1}%)",
                primary.model_id,
                primary.plan_id,
                primary.bucket_id,
                primary.tier.as_str(),
                policy.strategy,
                primary.effective_cost,
                primary.remaining_pct,
            )
        } else {
            format!(
                "target tier {} exhausted; fell back to {} ({}::{}) in tier {} (cost={:.2}, remaining={:.1}%)",
                policy.target_tier.as_str(),
                primary.model_id,
                primary.plan_id,
                primary.bucket_id,
                primary.tier.as_str(),
                primary.effective_cost,
                primary.remaining_pct,
            )
        };
        TierSelectionDecision::Selected { primary: primary.clone(), fallbacks: rest.to_vec(), reason }
    } else {
        let retry_after = earliest_reset.map(|ts| ts.saturating_sub(now_ms).max(5_000)).unwrap_or(60_000);
        TierSelectionDecision::AllExhausted {
            earliest_reset_at_epoch_ms: earliest_reset,
            exhausted_buckets,
            recommended_retry_after_ms: retry_after,
        }
    }
}

/// Per-bucket quota utilization and waste-risk telemetry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BucketUtilizationReport {
    /// Plan identifier.
    pub plan_id: String,
    /// Bucket identifier.
    pub bucket_id: String,
    /// Tiers covered by this bucket's models.
    pub covered_tiers: Vec<ModelTier>,
    /// Used quota percentage (`100.0 - remaining_pct`).
    pub used_pct: f64,
    /// Remaining quota percentage (`0.0..=100.0`).
    pub remaining_pct: f64,
    /// Milliseconds until reset, if known.
    pub ms_until_reset: Option<u64>,
    /// `true` when significant quota (`>= 20%`) remains with `<= 2h` until reset (risk of expiring unused).
    pub waste_risk: bool,
    /// Burn urgency score (`remaining_pct / hours_until_reset`).
    pub burn_urgency_pct_per_hour: f64,
}

/// Aggregate multi-plan utilization summary to help operators reach ~100% quota usage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanUtilizationSummary {
    /// Average used percentage across enabled buckets (`0.0..=100.0`).
    pub average_used_pct: f64,
    /// Total enabled buckets inspected.
    pub enabled_bucket_count: usize,
    /// Buckets at risk of expiring with unused quota.
    pub waste_risk_buckets: Vec<String>,
    /// Per-bucket details ordered by highest burn urgency first.
    pub buckets: Vec<BucketUtilizationReport>,
}

/// Compute a multi-plan utilization and waste-risk report at `now_ms`.
#[must_use]
pub fn compute_plan_utilization(
    catalog: &ModelCatalog,
    buckets: &[PlanQuotaBucket],
    now_ms: u64,
    waste_window_ms: u64,
) -> PlanUtilizationSummary {
    let mut reports = Vec::new();
    let mut used_sum = 0.0;
    let mut waste_risk_buckets = Vec::new();

    for bucket in buckets.iter().filter(|b| b.enabled) {
        let mut tiers: Vec<ModelTier> =
            bucket.models.iter().filter_map(|m| catalog.find(m).map(|s| catalog.tier_of(s))).collect();
        tiers.sort();
        tiers.dedup();

        let remaining = bucket.remaining_pct.clamp(0.0, 100.0);
        let used = 100.0 - remaining;
        used_sum += used;

        let ms_until = bucket.ms_until_reset(now_ms);
        let waste_risk = remaining >= 20.0 && ms_until.is_some_and(|ms| ms <= waste_window_ms);
        if waste_risk {
            waste_risk_buckets.push(bucket.composite_key());
        }
        reports.push(BucketUtilizationReport {
            plan_id: bucket.plan_id.clone(),
            bucket_id: bucket.bucket_id.clone(),
            covered_tiers: tiers,
            used_pct: used,
            remaining_pct: remaining,
            ms_until_reset: ms_until,
            waste_risk,
            burn_urgency_pct_per_hour: burn_urgency(bucket, now_ms),
        });
    }

    reports.sort_by(|a, b| {
        b.burn_urgency_pct_per_hour
            .partial_cmp(&a.burn_urgency_pct_per_hour)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.plan_id.cmp(&b.plan_id))
            .then_with(|| a.bucket_id.cmp(&b.bucket_id))
    });

    let count = reports.len();
    PlanUtilizationSummary {
        average_used_pct: if count == 0 { 0.0 } else { used_sum / count as f64 },
        enabled_bucket_count: count,
        waste_risk_buckets,
        buckets: reports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_neutral_catalog() -> ModelCatalog {
        ModelCatalog {
            source: "operator-test-catalog".into(),
            thresholds: TierScoreThresholds::default(),
            models: vec![
                // --- L4: Peak Frontier (>= 60) ---
                ModelSpec {
                    model_id: "model-n-xhigh".into(),
                    family: "family-gamma".into(),
                    aliases: vec!["n-xhigh".into()],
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
                    aliases: vec!["model-a-max".into(), "a-xhigh".into()],
                    intelligence_score: 64.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(6.13),
                    tier_override: None,
                    reasoning_effort: Some("xhigh".into()),
                },
                ModelSpec {
                    model_id: "model-f-max".into(),
                    family: "family-beta".into(),
                    aliases: vec!["f-max".into(), "f-xhigh".into()],
                    intelligence_score: 65.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(26.54),
                    tier_override: None,
                    reasoning_effort: Some("max".into()),
                },
                // --- L3: High-Reasoning Architecture & Review (50..60) ---
                ModelSpec {
                    model_id: "model-s-high".into(),
                    family: "family-alpha".into(),
                    aliases: vec!["s-high".into()],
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
                    aliases: vec!["n-high".into()],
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
                    aliases: vec!["o-max".into(), "o-high".into()],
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
                    aliases: vec!["model-a".into(), "a-high".into()],
                    intelligence_score: 59.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(4.10),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                ModelSpec {
                    model_id: "model-f-high".into(),
                    family: "family-beta".into(),
                    aliases: vec!["f-high".into()],
                    intelligence_score: 58.5,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(12.20),
                    tier_override: None,
                    reasoning_effort: Some("high".into()),
                },
                // --- L2: Capable Execution & Coding (35..50) ---
                ModelSpec {
                    model_id: "model-h-high".into(),
                    family: "family-gamma".into(),
                    aliases: vec!["h-high".into()],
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
                    aliases: vec!["model-s".into(), "s-medium".into()],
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
                    aliases: vec!["n-medium".into()],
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
                    aliases: vec!["o-medium".into()],
                    intelligence_score: 48.0,
                    input_usd_per_m: 4.00,
                    output_usd_per_m: 20.00,
                    est_cost_per_task_usd: Some(4.80),
                    tier_override: None,
                    reasoning_effort: Some("medium".into()),
                },
                ModelSpec {
                    model_id: "model-a-medium".into(),
                    family: "family-alpha".into(),
                    aliases: vec!["a-medium".into()],
                    intelligence_score: 49.0,
                    input_usd_per_m: 8.00,
                    output_usd_per_m: 40.00,
                    est_cost_per_task_usd: Some(2.60),
                    tier_override: None,
                    reasoning_effort: Some("medium".into()),
                },
                // --- L1: Fast Triage, Summarization & Bulk (< 35) ---
                ModelSpec {
                    model_id: "model-l-max".into(),
                    family: "family-alpha".into(),
                    aliases: vec!["l-max".into(), "model-l".into()],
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
                    aliases: vec!["h-low".into()],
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

    fn multi_plan_buckets(now_ms: u64) -> Vec<PlanQuotaBucket> {
        vec![
            PlanQuotaBucket {
                plan_id: "plan-alpha".into(),
                bucket_id: "bucket-beta".into(),
                harness: HarnessKind::AcpV1,
                payer: PayerMode::NativeSubscription,
                models: vec!["model-o-max".into(), "model-o-medium".into()],
                remaining_pct: 60.0,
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
                remaining_pct: 50.0,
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
                remaining_pct: 90.0,
                reset_at_epoch_ms: Some(now_ms + 5 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 8,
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
                remaining_pct: 80.0,
                reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
                window_duration_ms: Some(5 * 3_600_000),
                cooldown_until_epoch_ms: None,
                active_sessions: 0,
                max_concurrent: 6,
                enabled: true,
                cost_multiplier: 1.0,
            },
        ]
    }

    #[test]
    fn default_catalog_is_empty_and_deserializes_custom_models() {
        let def = ModelCatalog::default();
        assert!(def.models.is_empty());
        assert_eq!(def.source, "custom");
        for tier in ModelTier::ALL_DESC {
            assert!(def.models_in_tier(tier, ModelCostBasis::BlendedPerMillionTokens).is_empty());
        }

        let from_empty_json: ModelCatalog = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty_json, def);

        let custom_json = r#"{
            "source": "operator-v1",
            "models": [
                {
                    "model_id": "provider-alpha/reasoning-pro",
                    "family": "family-alpha",
                    "intelligence_score": 64.0,
                    "input_usd_per_m": 2.0,
                    "output_usd_per_m": 10.0
                }
            ]
        }"#;
        let custom: ModelCatalog = serde_json::from_str(custom_json).unwrap();
        assert_eq!(custom.source, "operator-v1");
        assert_eq!(custom.models.len(), 1);
        assert_eq!(
            custom.models_in_tier(ModelTier::L4, ModelCostBasis::BlendedPerMillionTokens)[0].model_id,
            "provider-alpha/reasoning-pro"
        );
    }

    #[test]
    fn catalog_classifies_four_tiers_and_sorts_lowest_cost_first() {
        let cat = sample_neutral_catalog();

        let l4 = cat.models_in_tier(ModelTier::L4, ModelCostBasis::BlendedPerMillionTokens);
        let l4_ids: Vec<&str> = l4.iter().map(|m| m.model_id.as_str()).collect();
        assert_eq!(l4_ids, vec!["model-n-xhigh", "model-f-max", "model-a-xhigh"]);

        // By per-task cost, model-a-xhigh ($6.13) beats model-n-xhigh ($6.44) and model-f-max ($26.54).
        let l4_task = cat.models_in_tier(ModelTier::L4, ModelCostBasis::EstimatedCostPerTaskUsd);
        assert_eq!(l4_task[0].model_id, "model-a-xhigh");
        assert_eq!(l4_task[1].model_id, "model-n-xhigh");
        assert_eq!(l4_task[2].model_id, "model-f-max");

        let l3 = cat.models_in_tier(ModelTier::L3, ModelCostBasis::BlendedPerMillionTokens);
        assert_eq!(l3[0].model_id, "model-s-high");
        assert_eq!(l3[1].model_id, "model-n-high");
        assert_eq!(l3[2].model_id, "model-o-max");

        let l2 = cat.models_in_tier(ModelTier::L2, ModelCostBasis::BlendedPerMillionTokens);
        assert_eq!(l2[0].model_id, "model-h-high");
        assert_eq!(l2[1].model_id, "model-s-medium");

        let l1 = cat.models_in_tier(ModelTier::L1, ModelCostBasis::BlendedPerMillionTokens);
        assert_eq!(l1[0].model_id, "model-l-max");
        assert_eq!(l1[1].model_id, "model-h-low");
    }

    #[test]
    fn lowest_cost_first_spills_across_plans_as_buckets_drain() {
        let now = 1_765_000_000_000;
        let cat = sample_neutral_catalog();
        let mut buckets = multi_plan_buckets(now);

        let policy = TierSelectionPolicy {
            target_tier: ModelTier::L3,
            strategy: TierRoutingStrategy::LowestCostFirst,
            ..Default::default()
        };

        // 1. Lowest cost in L3 is model-s-high (bucket-shared).
        let d1 = select_tiered_model(&cat, &buckets, &policy, now);
        match d1 {
            TierSelectionDecision::Selected { primary, fallbacks, .. } => {
                assert_eq!(primary.model_id, "model-s-high");
                assert_eq!(primary.plan_id, "plan-shared");
                assert!(fallbacks.iter().any(|c| c.model_id == "model-n-high"));
                assert!(fallbacks.iter().any(|c| c.model_id == "model-o-max"));
            }
            other => panic!("expected Selected, got {other:?}"),
        }

        // 2. Drain bucket-shared to 0% -> spills to model-n-high (next cheapest in L3).
        buckets[3].remaining_pct = 0.0;
        let d2 = select_tiered_model(&cat, &buckets, &policy, now);
        match d2 {
            TierSelectionDecision::Selected { primary, .. } => {
                assert_eq!(primary.model_id, "model-n-high");
                assert_eq!(primary.bucket_id, "bucket-gamma-1");
            }
            other => panic!("expected Selected, got {other:?}"),
        }

        // 3. Drain bucket-gamma-1 too -> spills to model-o-max.
        buckets[1].remaining_pct = 0.0;
        let d3 = select_tiered_model(&cat, &buckets, &policy, now);
        match d3 {
            TierSelectionDecision::Selected { primary, .. } => {
                assert_eq!(primary.model_id, "model-o-max");
                assert_eq!(primary.bucket_id, "bucket-beta");
            }
            other => panic!("expected Selected, got {other:?}"),
        }
    }

    #[test]
    fn pre_reset_burst_promotes_expiring_bucket_to_avoid_wasted_quota() {
        let now = 1_765_000_000_000;
        let cat = sample_neutral_catalog();
        let mut buckets = multi_plan_buckets(now);
        // bucket-beta resets in 30m with 60% still unused; bucket-shared resets in 4h.
        buckets[0].reset_at_epoch_ms = Some(now + 30 * 60_000);

        let policy = TierSelectionPolicy {
            target_tier: ModelTier::L3,
            strategy: TierRoutingStrategy::LowestCostWithPreResetBurst,
            ..Default::default()
        };
        let decision = select_tiered_model(&cat, &buckets, &policy, now);
        match decision {
            TierSelectionDecision::Selected { primary, .. } => {
                assert_eq!(primary.model_id, "model-o-max");
                assert_eq!(primary.bucket_id, "bucket-beta");
            }
            other => panic!("expected Selected, got {other:?}"),
        }

        let summary = compute_plan_utilization(&cat, &buckets, now, 2 * 3_600_000);
        assert_eq!(summary.waste_risk_buckets, vec!["plan-alpha::bucket-beta".to_string()]);
    }

    #[test]
    fn all_exhausted_reports_earliest_reset_timestamp() {
        let now = 1_765_000_000_000;
        let cat = sample_neutral_catalog();
        let mut buckets = multi_plan_buckets(now);
        for b in &mut buckets {
            b.remaining_pct = 0.0;
        }
        buckets[0].reset_at_epoch_ms = Some(now + 15 * 60_000);

        let policy = TierSelectionPolicy {
            target_tier: ModelTier::L3,
            fallback: TierFallbackDirection::Strict,
            ..Default::default()
        };
        match select_tiered_model(&cat, &buckets, &policy, now) {
            TierSelectionDecision::AllExhausted { earliest_reset_at_epoch_ms, exhausted_buckets, .. } => {
                assert_eq!(earliest_reset_at_epoch_ms, Some(now + 15 * 60_000));
                assert!(exhausted_buckets.contains(&"plan-alpha::bucket-beta".to_string()));
                assert!(exhausted_buckets.contains(&"plan-alpha::bucket-gamma-1".to_string()));
                assert!(exhausted_buckets.contains(&"plan-shared::bucket-shared".to_string()));
            }
            other => panic!("expected AllExhausted, got {other:?}"),
        }
    }
}
