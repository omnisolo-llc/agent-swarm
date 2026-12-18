//! Slowness triage and same-tier latency auto-switch.
//!
//! * [`LatencyWindowTracker`] keeps rolling 10-minute / 60-minute HDR
//!   histograms of time-to-first-token (TTFT) and full turn latency per
//!   `(pool_id, worker_id, surface)` key and answers P50/P90/P99 queries.
//! * [`classify_pool_slowness`] turns per-worker percentiles into an instant
//!   [`SlownessVerdict`] that separates one slow worker/slot from pool-wide
//!   upstream congestion.
//! * [`evaluate_latency_switch`] applies a [`LatencyAutoSwitchPolicy`]: when a
//!   turn has waited past the latency threshold it either re-slots inside the
//!   same pool (localized slowness) or moves to a healthier pool of the *same*
//!   capability tier, respecting cooldowns and never touching Arena pools.
//!
//! Everything is synchronous and I/O-free; time is always passed in as
//! `now_ms` (milliseconds since the Unix epoch).

use crate::pool_routing::CapabilityTier;
use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// Fine bucket width backing the 10-minute window.
pub const FINE_BUCKET_MS: u64 = 60_000;
/// Coarse bucket width backing the 60-minute window.
pub const COARSE_BUCKET_MS: u64 = 300_000;
/// Default same-tier latency auto-switch threshold (30 seconds).
pub const DEFAULT_LATENCY_SWITCH_THRESHOLD_MS: u64 = 30_000;

/// Rolling window used for latency queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollingWindow {
    TenMinutes,
    SixtyMinutes,
}

impl RollingWindow {
    /// Window length in milliseconds.
    #[must_use]
    pub const fn duration_ms(self) -> u64 {
        match self {
            Self::TenMinutes => 600_000,
            Self::SixtyMinutes => 3_600_000,
        }
    }
}

/// Which latency series a sample belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyMetric {
    /// Time to first streamed token.
    Ttft,
    /// Full turn wall-clock latency.
    TurnLatency,
}

/// Identity of a latency series.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LatencyKey {
    pub pool_id: String,
    pub worker_id: String,
    /// Harness surface (for example `acp`, `cli`, `http`).
    pub surface: String,
}

impl LatencyKey {
    #[must_use]
    pub fn new(pool_id: impl Into<String>, worker_id: impl Into<String>, surface: impl Into<String>) -> Self {
        Self { pool_id: pool_id.into(), worker_id: worker_id.into(), surface: surface.into() }
    }
}

/// Percentile summary for one series over one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyPercentiles {
    pub count: u64,
    pub p50_ms: u64,
    pub p90_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
}

impl LatencyPercentiles {
    fn from_histogram(h: &Histogram<u64>) -> Option<Self> {
        if h.is_empty() {
            return None;
        }
        Some(Self {
            count: h.len(),
            p50_ms: h.value_at_quantile(0.50),
            p90_ms: h.value_at_quantile(0.90),
            p99_ms: h.value_at_quantile(0.99),
            max_ms: h.max(),
        })
    }
}

/// Tracker configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyTrackerConfig {
    /// Largest trackable latency; larger samples are clamped.
    pub max_trackable_ms: u64,
    /// HDR significant figures (1..=5). `2` keeps relative error below 1%.
    pub significant_figures: u8,
    /// Upper bound on distinct series; least recently updated keys are evicted.
    pub max_keys: usize,
}

impl Default for LatencyTrackerConfig {
    fn default() -> Self {
        Self { max_trackable_ms: 3_600_000, significant_figures: 2, max_keys: 4_096 }
    }
}

const MAX_RING_BUCKETS: usize = 512;

/// Ring of time-bucketed histograms covering `horizon_ms`.
#[derive(Clone, Debug)]
struct BucketRing {
    width_ms: u64,
    horizon_ms: u64,
    max_seen_ms: u64,
    buckets: VecDeque<(u64, Histogram<u64>)>,
}

impl BucketRing {
    fn new(width_ms: u64, horizon_ms: u64) -> Self {
        Self { width_ms: width_ms.max(1), horizon_ms, max_seen_ms: 0, buckets: VecDeque::new() }
    }

    fn prune(&mut self, now_ms: u64) {
        let high = now_ms.max(self.max_seen_ms);
        let cutoff = high.saturating_sub(self.horizon_ms);
        while self.buckets.front().is_some_and(|(start, _)| start.saturating_add(self.width_ms) <= cutoff) {
            self.buckets.pop_front();
        }
    }

    fn record(&mut self, now_ms: u64, value: u64, template: &Histogram<u64>) {
        if now_ms > self.max_seen_ms {
            self.max_seen_ms = now_ms;
        }
        let cutoff = self.max_seen_ms.saturating_sub(self.horizon_ms);
        let start = now_ms - now_ms % self.width_ms;
        if start.saturating_add(self.width_ms) <= cutoff {
            return;
        }
        self.prune(self.max_seen_ms);
        match self.buckets.binary_search_by_key(&start, |(s, _)| *s) {
            Ok(i) => self.buckets[i].1.saturating_record(value),
            Err(i) => {
                if self.buckets.len() >= MAX_RING_BUCKETS {
                    if i == 0 {
                        return;
                    }
                    self.buckets.pop_front();
                    let adj = i - 1;
                    let mut h = template.clone();
                    h.saturating_record(value);
                    self.buckets.insert(adj, (start, h));
                } else {
                    let mut h = template.clone();
                    h.saturating_record(value);
                    self.buckets.insert(i, (start, h));
                }
            }
        }
    }

    fn merge_into(&self, now_ms: u64, window_ms: u64, out: &mut Histogram<u64>) {
        let cutoff = now_ms.saturating_sub(window_ms);
        for (start, h) in &self.buckets {
            if start.saturating_add(self.width_ms) > cutoff && *start <= now_ms {
                let _ = out.add(h);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[derive(Clone, Debug)]
struct SeriesRings {
    fine: BucketRing,
    coarse: BucketRing,
    last_update_ms: u64,
}

/// Rolling-window HDR latency tracker keyed by `(pool, worker, surface)`.
#[derive(Clone, Debug)]
pub struct LatencyWindowTracker {
    config: LatencyTrackerConfig,
    template: Histogram<u64>,
    series: HashMap<(LatencyKey, LatencyMetric), SeriesRings>,
}

impl Default for LatencyWindowTracker {
    fn default() -> Self {
        Self::new(LatencyTrackerConfig::default())
    }
}

impl LatencyWindowTracker {
    /// Build a tracker; invalid configuration values are clamped to sane bounds.
    #[must_use]
    pub fn new(config: LatencyTrackerConfig) -> Self {
        let config = LatencyTrackerConfig {
            max_trackable_ms: config.max_trackable_ms.max(2),
            significant_figures: config.significant_figures.clamp(1, 3),
            max_keys: config.max_keys.max(1),
        };
        let template = Histogram::<u64>::new_with_bounds(1, config.max_trackable_ms, config.significant_figures)
            .expect("clamped histogram bounds are always valid");
        Self { config, template, series: HashMap::new() }
    }

    /// Record one latency sample observed at `now_ms`.
    pub fn record(&mut self, key: &LatencyKey, metric: LatencyMetric, latency_ms: u64, now_ms: u64) {
        let map_key = (key.clone(), metric);
        if !self.series.contains_key(&map_key) && self.series.len() >= self.config.max_keys {
            self.evict_oldest();
        }
        let rings = self.series.entry(map_key).or_insert_with(|| SeriesRings {
            fine: BucketRing::new(FINE_BUCKET_MS, RollingWindow::TenMinutes.duration_ms()),
            coarse: BucketRing::new(COARSE_BUCKET_MS, RollingWindow::SixtyMinutes.duration_ms()),
            last_update_ms: now_ms,
        });
        let value = latency_ms.min(self.config.max_trackable_ms);
        rings.fine.record(now_ms, value, &self.template);
        rings.coarse.record(now_ms, value, &self.template);
        rings.last_update_ms = rings.last_update_ms.max(now_ms);
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) =
            self.series.iter().min_by_key(|(k, r)| (r.last_update_ms, (*k).clone())).map(|(k, _)| k.clone())
        {
            self.series.remove(&oldest);
        }
    }

    /// Drop expired buckets and fully idle series.
    pub fn prune(&mut self, now_ms: u64) {
        self.series.retain(|_, r| {
            r.fine.prune(now_ms);
            r.coarse.prune(now_ms);
            !(r.fine.is_empty() && r.coarse.is_empty())
        });
    }

    /// Number of live series.
    #[must_use]
    pub fn series_count(&self) -> usize {
        self.series.len()
    }

    fn merged<'a>(
        &self,
        rings: impl Iterator<Item = &'a SeriesRings>,
        window: RollingWindow,
        now_ms: u64,
    ) -> Histogram<u64> {
        let mut out = self.template.clone();
        out.reset();
        for r in rings {
            let ring = match window {
                RollingWindow::TenMinutes => &r.fine,
                RollingWindow::SixtyMinutes => &r.coarse,
            };
            ring.merge_into(now_ms, window.duration_ms(), &mut out);
        }
        out
    }

    /// Percentiles for one exact series.
    #[must_use]
    pub fn percentiles(
        &self,
        key: &LatencyKey,
        metric: LatencyMetric,
        window: RollingWindow,
        now_ms: u64,
    ) -> Option<LatencyPercentiles> {
        let rings = self.series.get(&(key.clone(), metric))?;
        LatencyPercentiles::from_histogram(&self.merged(std::iter::once(rings), window, now_ms))
    }

    /// Percentiles for every worker in `pool_id`, merged across surfaces.
    #[must_use]
    pub fn worker_percentiles(
        &self,
        pool_id: &str,
        metric: LatencyMetric,
        window: RollingWindow,
        now_ms: u64,
    ) -> BTreeMap<String, LatencyPercentiles> {
        let workers: BTreeSet<&str> = self
            .series
            .keys()
            .filter(|(k, m)| k.pool_id == pool_id && *m == metric)
            .map(|(k, _)| k.worker_id.as_str())
            .collect();
        workers
            .into_iter()
            .filter_map(|w| {
                let rings =
                    self.series.iter().filter(|((k, m), _)| k.pool_id == pool_id && k.worker_id == w && *m == metric);
                let h = self.merged(rings.map(|(_, r)| r), window, now_ms);
                LatencyPercentiles::from_histogram(&h).map(|p| (w.to_owned(), p))
            })
            .collect()
    }

    /// Pool-wide percentiles merged across all workers and surfaces.
    #[must_use]
    pub fn pool_percentiles(
        &self,
        pool_id: &str,
        metric: LatencyMetric,
        window: RollingWindow,
        now_ms: u64,
    ) -> Option<LatencyPercentiles> {
        let rings = self.series.iter().filter(|((k, m), _)| k.pool_id == pool_id && *m == metric).map(|(_, r)| r);
        LatencyPercentiles::from_histogram(&self.merged(rings, window, now_ms))
    }
}

/// Thresholds for [`classify_pool_slowness`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlownessThresholds {
    /// A worker whose P90 meets or exceeds this is considered slow.
    pub slow_p90_ms: u64,
    /// Minimum samples before a worker participates in triage.
    pub min_samples: u64,
    /// Slow-worker fraction (0..=1) at or above which slowness is pool-wide.
    pub pool_wide_fraction: f64,
}

impl Default for SlownessThresholds {
    fn default() -> Self {
        Self { slow_p90_ms: DEFAULT_LATENCY_SWITCH_THRESHOLD_MS, min_samples: 5, pool_wide_fraction: 0.5 }
    }
}

/// Instant slowness verdict for a pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum SlownessVerdict {
    /// No evaluated worker is slow (or there is not enough data to act).
    Healthy,
    /// A minority of workers/slots are slow while healthy peers exist.
    LocalizedSlowWorker { slow_worker_ids: Vec<String> },
    /// Most (or all) workers are slow: upstream congestion for the pool.
    PoolWideOverload { slow_worker_ids: Vec<String> },
}

/// Triage report with the verdict and the evidence used to reach it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlownessReport {
    pub pool_id: String,
    pub metric: LatencyMetric,
    pub window: RollingWindow,
    pub verdict: SlownessVerdict,
    /// Workers with at least `min_samples` samples.
    pub evaluated_workers: usize,
    /// Per-worker P90 for evaluated workers.
    pub worker_p90_ms: BTreeMap<String, u64>,
    /// Pool-wide merged percentiles, if any samples exist.
    pub pool: Option<LatencyPercentiles>,
}

/// Classify a pool as healthy, localized-slow, or pool-wide overloaded.
#[must_use]
pub fn classify_pool_slowness(
    tracker: &LatencyWindowTracker,
    pool_id: &str,
    metric: LatencyMetric,
    window: RollingWindow,
    thresholds: &SlownessThresholds,
    now_ms: u64,
) -> SlownessReport {
    let evaluated: BTreeMap<String, u64> = tracker
        .worker_percentiles(pool_id, metric, window, now_ms)
        .into_iter()
        .filter(|(_, p)| p.count >= thresholds.min_samples.max(1))
        .map(|(w, p)| (w, p.p90_ms))
        .collect();
    let slow: Vec<String> =
        evaluated.iter().filter(|(_, p90)| **p90 >= thresholds.slow_p90_ms).map(|(w, _)| w.clone()).collect();
    let verdict = if slow.is_empty() {
        SlownessVerdict::Healthy
    } else {
        let fraction = slow.len() as f64 / evaluated.len() as f64;
        let has_healthy_peer = slow.len() < evaluated.len();
        if has_healthy_peer && fraction < thresholds.pool_wide_fraction {
            SlownessVerdict::LocalizedSlowWorker { slow_worker_ids: slow }
        } else {
            SlownessVerdict::PoolWideOverload { slow_worker_ids: slow }
        }
    };
    SlownessReport {
        pool_id: pool_id.to_owned(),
        metric,
        window,
        verdict,
        evaluated_workers: evaluated.len(),
        worker_p90_ms: evaluated,
        pool: tracker.pool_percentiles(pool_id, metric, window, now_ms),
    }
}

/// Same-tier latency auto-switch policy.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct LatencyAutoSwitchPolicy {
    pub enabled: bool,
    /// Wait (or P90 TTFT) at or above which a switch is considered.
    pub threshold_ms: u64,
    /// Minimum spacing between two automatic switches for one session.
    pub cooldown_ms: u64,
    /// Minimum remaining quota percentage a target pool must have.
    pub min_target_remaining_pct: f64,
}

impl Default for LatencyAutoSwitchPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold_ms: DEFAULT_LATENCY_SWITCH_THRESHOLD_MS,
            cooldown_ms: 600_000,
            min_target_remaining_pct: 10.0,
        }
    }
}

/// A pool considered by [`evaluate_latency_switch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LatencySwitchPool {
    pub pool_id: String,
    pub tier: CapabilityTier,
    pub is_arena_pool: bool,
    pub remaining_pct: f64,
    /// Recent P90 TTFT for the pool, if known.
    pub p90_ttft_ms: Option<u64>,
}

/// Inputs for one switch evaluation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LatencySwitchInput {
    pub current: LatencySwitchPool,
    /// Elapsed wait of the in-flight turn without a first token.
    pub observed_wait_ms: u64,
    /// Current pool slowness verdict, if triage has run.
    pub verdict: Option<SlownessVerdict>,
    /// Worker currently serving the session.
    pub current_worker_id: Option<String>,
    pub candidates: Vec<LatencySwitchPool>,
    pub last_switch_at_ms: Option<u64>,
    pub now_ms: u64,
}

/// Why a switch was not performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyStayReason {
    PolicyDisabled,
    ArenaPool,
    BelowThreshold,
    CooldownActive,
    NoSameTierCandidate,
}

/// Decision returned by [`evaluate_latency_switch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum LatencySwitchDecision {
    Stay {
        reason: LatencyStayReason,
    },
    /// The serving worker is a localized outlier: move to a healthy slot in the same pool.
    ReslotSamePool {
        slow_worker_id: String,
    },
    /// Move to a faster pool of the same capability tier.
    SwitchPool {
        to_pool_id: String,
        tier: CapabilityTier,
    },
}

/// Evaluate the same-tier latency auto-switch policy. Fail-closed: Arena
/// pools are never switched from or to, and cross-tier moves never happen.
#[must_use]
pub fn evaluate_latency_switch(policy: &LatencyAutoSwitchPolicy, input: &LatencySwitchInput) -> LatencySwitchDecision {
    use LatencySwitchDecision::Stay;
    if !policy.enabled {
        return Stay { reason: LatencyStayReason::PolicyDisabled };
    }
    if input.current.is_arena_pool {
        return Stay { reason: LatencyStayReason::ArenaPool };
    }
    let p90_slow = input.current.p90_ttft_ms.is_some_and(|p| p >= policy.threshold_ms);
    if input.observed_wait_ms < policy.threshold_ms && !p90_slow {
        return Stay { reason: LatencyStayReason::BelowThreshold };
    }
    if let Some(last) = input.last_switch_at_ms {
        if input.now_ms.saturating_sub(last) < policy.cooldown_ms {
            return Stay { reason: LatencyStayReason::CooldownActive };
        }
    }
    if let (Some(SlownessVerdict::LocalizedSlowWorker { slow_worker_ids }), Some(worker)) =
        (&input.verdict, &input.current_worker_id)
    {
        if slow_worker_ids.iter().any(|w| w == worker) {
            return LatencySwitchDecision::ReslotSamePool { slow_worker_id: worker.clone() };
        }
    }
    let best = input
        .candidates
        .iter()
        .filter(|c| {
            !c.is_arena_pool
                && c.tier == input.current.tier
                && c.pool_id != input.current.pool_id
                && c.remaining_pct.is_finite()
                && c.remaining_pct >= policy.min_target_remaining_pct
                && c.p90_ttft_ms.is_none_or(|p| p < policy.threshold_ms)
        })
        .min_by(|a, b| {
            let la = a.p90_ttft_ms.unwrap_or(u64::MAX);
            let lb = b.p90_ttft_ms.unwrap_or(u64::MAX);
            la.cmp(&lb)
                .then_with(|| b.remaining_pct.total_cmp(&a.remaining_pct))
                .then_with(|| a.pool_id.cmp(&b.pool_id))
        });
    match best {
        Some(c) => LatencySwitchDecision::SwitchPool { to_pool_id: c.pool_id.clone(), tier: c.tier },
        None => Stay { reason: LatencyStayReason::NoSameTierCandidate },
    }
}

#[cfg(test)]
mod tests;
