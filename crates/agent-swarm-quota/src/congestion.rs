//! Provider congestion analytics: trimmed means, percentiles, smoothing,
//! S-plot exceedance curves, four-zone queue distribution bars, new-roll odds,
//! and decomposed pipeline stage series.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Default S-plot latency exceedance thresholds in seconds.
pub const DEFAULT_S_PLOT_THRESHOLDS_SEC: [f64; 6] = [1.0, 2.0, 5.0, 10.0, 30.0, 60.0];

/// Lookback window for congestion aggregation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionWindow {
    FifteenMinutes,
    OneHour,
    SixHours,
    TwentyFourHours,
}

/// Summary statistic kind for congestion series.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionStat {
    TrimmedMean,
    P50,
    P90,
    P95,
    P99,
}

/// Time-series smoothing bucket size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmoothingInterval {
    Raw,
    Window3,
    Window5,
    Window15,
}

impl SmoothingInterval {
    #[must_use]
    pub const fn window_size(self) -> usize {
        match self {
            Self::Raw => 1,
            Self::Window3 => 3,
            Self::Window5 => 5,
            Self::Window15 => 15,
        }
    }
}

/// Single `(threshold_sec, exceedance_probability)` coordinate on an S-plot.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SPlotPoint {
    /// Latency threshold in seconds.
    pub threshold_sec: f64,
    /// Fraction (`0.0..=1.0`) of observations strictly exceeding `threshold_sec`.
    pub exceedance_prob: f64,
}

/// Four-zone breakdown of queue/TTFT latencies (`fast`, `moderate`, `slow`, `severe`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FourZoneQueueBars {
    /// Percentage of samples `< 2s`.
    pub fast_pct: f64,
    /// Percentage of samples `2s..5s`.
    pub moderate_pct: f64,
    /// Percentage of samples `5s..15s`.
    pub slow_pct: f64,
    /// Percentage of samples `>= 15s`.
    pub severe_pct: f64,
    /// Total finite samples evaluated.
    pub sample_count: usize,
}

/// Estimated probability of landing a fast, uncongested roll right now.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct NewRollOdds {
    /// Probability (`0.0..=1.0`) a new request finishes within the fast SLA.
    pub fast_roll_prob: f64,
    /// Estimated expected wait time in seconds.
    pub expected_wait_sec: f64,
    /// Total samples backing the estimate.
    pub sample_count: usize,
}

/// Category of a decomposed request-pipeline latency stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageSeriesCategory {
    Queue,
    Prefill,
    Decode,
    ToolRoundTrip,
}

/// Canonical specification for a pipeline stage series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageSeriesSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub category: StageSeriesCategory,
}

/// Canonical four-stage request lifecycle decomposition.
pub const CANONICAL_STAGE_SERIES: [StageSeriesSpec; 4] = [
    StageSeriesSpec { id: "queue_wait", label: "Queue Wait", category: StageSeriesCategory::Queue },
    StageSeriesSpec { id: "ttft_prefill", label: "TTFT / Prefill", category: StageSeriesCategory::Prefill },
    StageSeriesSpec { id: "decode_stream", label: "Decode Stream", category: StageSeriesCategory::Decode },
    StageSeriesSpec { id: "tool_exec", label: "Tool Round-Trip", category: StageSeriesCategory::ToolRoundTrip },
];

/// Evaluated summary metrics for one stage series.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvaluatedStageSeries {
    pub id: String,
    pub label: String,
    pub category: StageSeriesCategory,
    pub trimmed_mean_sec: f64,
    pub p50_sec: f64,
    pub p95_sec: f64,
    pub sample_count: usize,
}

/// Grouped decomposed latency series with total end-to-end estimate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecomposedStageSeriesGroup {
    pub stages: Vec<EvaluatedStageSeries>,
    pub total_p50_sec: f64,
    pub total_p95_sec: f64,
}

fn sorted_finite(samples: &[f64]) -> Vec<f64> {
    let mut vals: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite() && *v >= 0.0).collect();
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    vals
}

/// Compute a symmetric trimmed mean, discarding `trim_fraction` (`0.0..0.5`)
/// from each tail to resist single-request outliers.
#[must_use]
pub fn compute_trimmed_mean(samples: &[f64], trim_fraction: f64) -> f64 {
    let vals = sorted_finite(samples);
    if vals.is_empty() {
        return 0.0;
    }
    let frac = if trim_fraction.is_finite() { trim_fraction.clamp(0.0, 0.49) } else { 0.0 };
    let trim = ((vals.len() as f64) * frac).floor() as usize;
    let slice = if trim * 2 < vals.len() { &vals[trim..vals.len() - trim] } else { &vals[..] };
    slice.iter().sum::<f64>() / slice.len() as f64
}

/// Compute linear-interpolated percentile (`0.0..=100.0`) over finite non-negative samples.
#[must_use]
pub fn compute_percentile(samples: &[f64], percentile: f64) -> f64 {
    let vals = sorted_finite(samples);
    if vals.is_empty() {
        return 0.0;
    }
    if vals.len() == 1 {
        return vals[0];
    }
    let p = if percentile.is_finite() { percentile.clamp(0.0, 100.0) } else { 0.0 };
    let rank = (p / 100.0) * (vals.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        vals[lo]
    } else {
        let weight = rank - lo as f64;
        vals[lo] * (1.0 - weight) + vals[hi] * weight
    }
}

/// Apply trailing moving-average smoothing over finite values.
#[must_use]
pub fn smooth_series(values: &[f64], interval: SmoothingInterval) -> Vec<f64> {
    let w = interval.window_size();
    if w <= 1 || values.is_empty() {
        return values.to_vec();
    }
    let mut out = Vec::with_capacity(values.len());
    for i in 0..values.len() {
        let start = i.saturating_add(1).saturating_sub(w);
        let mut sum = 0.0;
        let mut count = 0usize;
        for &v in &values[start..=i] {
            if v.is_finite() {
                sum += v;
                count += 1;
            }
        }
        out.push(if count > 0 { sum / count as f64 } else { 0.0 });
    }
    out
}

/// Compute empirical exceedance probabilities `P(X > t)` for every threshold.
#[must_use]
pub fn compute_s_plot_exceedance(samples_sec: &[f64], thresholds_sec: &[f64]) -> Vec<SPlotPoint> {
    let vals = sorted_finite(samples_sec);
    let total = vals.len();
    thresholds_sec
        .iter()
        .copied()
        .map(|threshold_sec| {
            let exceedance_prob = if total == 0 {
                0.0
            } else {
                let over = vals.iter().filter(|&&v| v > threshold_sec).count();
                over as f64 / total as f64
            };
            SPlotPoint { threshold_sec, exceedance_prob }
        })
        .collect()
}

/// Categorize latency observations into four queue health zones.
#[must_use]
pub fn compute_four_zone_queue_bars(samples_sec: &[f64]) -> FourZoneQueueBars {
    let vals = sorted_finite(samples_sec);
    if vals.is_empty() {
        return FourZoneQueueBars::default();
    }
    let (mut fast, mut moderate, mut slow, mut severe) = (0usize, 0usize, 0usize, 0usize);
    for v in &vals {
        if *v < 2.0 {
            fast += 1;
        } else if *v < 5.0 {
            moderate += 1;
        } else if *v < 15.0 {
            slow += 1;
        } else {
            severe += 1;
        }
    }
    let n = vals.len() as f64;
    FourZoneQueueBars {
        fast_pct: (fast as f64 / n) * 100.0,
        moderate_pct: (moderate as f64 / n) * 100.0,
        slow_pct: (slow as f64 / n) * 100.0,
        severe_pct: (severe as f64 / n) * 100.0,
        sample_count: vals.len(),
    }
}

/// Compute probability of landing a request under `fast_sla_sec` and trimmed expected wait.
#[must_use]
pub fn compute_new_roll_odds(samples_sec: &[f64], fast_sla_sec: f64) -> NewRollOdds {
    let vals = sorted_finite(samples_sec);
    if vals.is_empty() {
        return NewRollOdds { fast_roll_prob: 1.0, expected_wait_sec: 0.0, sample_count: 0 };
    }
    let sla = if fast_sla_sec.is_finite() && fast_sla_sec > 0.0 { fast_sla_sec } else { 2.0 };
    let fast = vals.iter().filter(|&&v| v <= sla).count();
    NewRollOdds {
        fast_roll_prob: fast as f64 / vals.len() as f64,
        expected_wait_sec: compute_trimmed_mean(&vals, 0.10),
        sample_count: vals.len(),
    }
}

/// Evaluate decomposed latency series across the four canonical pipeline stages.
#[must_use]
pub fn build_decomposed_stage_series(
    queue_samples: &[f64],
    prefill_samples: &[f64],
    decode_samples: &[f64],
    tool_samples: &[f64],
) -> DecomposedStageSeriesGroup {
    let inputs = [queue_samples, prefill_samples, decode_samples, tool_samples];
    let mut stages = Vec::with_capacity(CANONICAL_STAGE_SERIES.len());
    let mut total_p50_sec = 0.0;
    let mut total_p95_sec = 0.0;
    for (spec, samples) in CANONICAL_STAGE_SERIES.iter().zip(inputs.iter()) {
        let vals = sorted_finite(samples);
        let p50 = compute_percentile(&vals, 50.0);
        let p95 = compute_percentile(&vals, 95.0);
        total_p50_sec += p50;
        total_p95_sec += p95;
        stages.push(EvaluatedStageSeries {
            id: spec.id.to_owned(),
            label: spec.label.to_owned(),
            category: spec.category,
            trimmed_mean_sec: compute_trimmed_mean(&vals, 0.10),
            p50_sec: p50,
            p95_sec: p95,
            sample_count: vals.len(),
        });
    }
    DecomposedStageSeriesGroup { stages, total_p50_sec, total_p95_sec }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_s_plot_four_zone_and_stage_decomposition() {
        let samples = [0.8, 1.2, 1.5, 3.0, 4.0, 7.5, 18.0, 120.0];
        let trimmed = compute_trimmed_mean(&samples, 0.15);
        assert!(trimmed < 10.0, "outlier trimmed: {trimmed}");
        assert!((compute_percentile(&samples, 50.0) - 3.5).abs() < 1e-6);

        let smoothed = smooth_series(&[1.0, 2.0, 6.0], SmoothingInterval::Window3);
        assert!((smoothed[2] - 3.0).abs() < 1e-6);

        let curve = compute_s_plot_exceedance(&samples, &DEFAULT_S_PLOT_THRESHOLDS_SEC);
        assert_eq!(curve.len(), DEFAULT_S_PLOT_THRESHOLDS_SEC.len());
        assert!(curve[0].exceedance_prob >= curve[5].exceedance_prob);

        let bars = compute_four_zone_queue_bars(&samples);
        assert_eq!(bars.sample_count, 8);
        assert!((bars.fast_pct + bars.moderate_pct + bars.slow_pct + bars.severe_pct - 100.0).abs() < 1e-6);

        let odds = compute_new_roll_odds(&samples, 2.0);
        assert!((odds.fast_roll_prob - 3.0 / 8.0).abs() < 1e-6);

        let group = build_decomposed_stage_series(&[0.5, 1.0], &[1.0, 2.0], &[2.0, 4.0], &[0.2, 0.4]);
        assert_eq!(group.stages.len(), 4);
        assert!(group.total_p95_sec >= group.total_p50_sec);
    }
}
