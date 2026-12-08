//! Tokenomics, session efficiency ranking, skill context-waste audits,
//! diagnostic doctor dry-run reports, and OpenTelemetry metric export.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Default OpenTelemetry metric prefix used by [`export_otel_metrics`].
pub const DEFAULT_OTEL_METRIC_PREFIX: &str = "agent_swarm";

/// Aggregation lookback window for tokenomics KPIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostTimeWindow {
    TwentyFourHours,
    SevenDays,
    ThirtyDays,
    AllTime,
}

impl CostTimeWindow {
    /// Duration in milliseconds (`None` for [`Self::AllTime`]).
    #[must_use]
    pub const fn duration_ms(self) -> Option<u64> {
        match self {
            Self::TwentyFourHours => Some(24 * 3_600 * 1_000),
            Self::SevenDays => Some(7 * 24 * 3_600 * 1_000),
            Self::ThirtyDays => Some(30 * 24 * 3_600 * 1_000),
            Self::AllTime => None,
        }
    }
}

/// Billing scope filter for multi-entity cost attribution.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum BillingEntityScope {
    All,
    Tenant { tenant_id: String },
    Project { project_id: String },
    Pool { pool_id: String },
}

/// Single session token & spend record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionTokenRecord {
    pub session_id: String,
    pub pool_id: String,
    pub tenant_id: Option<String>,
    pub project_id: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub estimated_cost_usd: f64,
    pub turns: u32,
    pub recorded_at_epoch_ms: u64,
}

impl SessionTokenRecord {
    /// Total tokens across input and output.
    #[must_use]
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Aggregated cost & cache-efficiency KPI summary.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostKpiSummary {
    pub total_sessions: usize,
    pub total_turns: u64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cached_input_tokens: u64,
    pub cache_hit_rate_pct: f64,
    pub estimated_spend_usd: f64,
    pub avg_cost_per_session_usd: f64,
}

fn filter_window(
    window: CostTimeWindow,
    records: &[SessionTokenRecord],
    now_epoch_ms: u64,
) -> Vec<&SessionTokenRecord> {
    let cutoff = window.duration_ms().map(|d| now_epoch_ms.saturating_sub(d));
    records.iter().filter(|r| cutoff.is_none_or(|c| r.recorded_at_epoch_ms >= c)).collect()
}

/// Compute aggregate cost & cache KPIs over `window`.
#[must_use]
pub fn compute_cost_kpi_summary(
    window: CostTimeWindow,
    records: &[SessionTokenRecord],
    now_epoch_ms: u64,
) -> CostKpiSummary {
    let filtered = filter_window(window, records, now_epoch_ms);
    summarize_records(&filtered)
}

/// Compute cost & cache KPIs restricted to a [`BillingEntityScope`].
#[must_use]
pub fn compute_scoped_cost_kpi_summary(
    window: CostTimeWindow,
    scope: &BillingEntityScope,
    records: &[SessionTokenRecord],
    now_epoch_ms: u64,
) -> CostKpiSummary {
    let filtered: Vec<&SessionTokenRecord> = filter_window(window, records, now_epoch_ms)
        .into_iter()
        .filter(|r| match scope {
            BillingEntityScope::All => true,
            BillingEntityScope::Tenant { tenant_id } => r.tenant_id.as_deref() == Some(tenant_id.as_str()),
            BillingEntityScope::Project { project_id } => r.project_id.as_deref() == Some(project_id.as_str()),
            BillingEntityScope::Pool { pool_id } => r.pool_id == *pool_id,
        })
        .collect();
    summarize_records(&filtered)
}

fn summarize_records(records: &[&SessionTokenRecord]) -> CostKpiSummary {
    if records.is_empty() {
        return CostKpiSummary::default();
    }
    let mut total_turns = 0u64;
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut total_cached_input_tokens = 0u64;
    let mut estimated_spend_usd = 0.0;
    for r in records {
        total_turns = total_turns.saturating_add(u64::from(r.turns));
        total_input_tokens = total_input_tokens.saturating_add(r.input_tokens);
        total_output_tokens = total_output_tokens.saturating_add(r.output_tokens);
        total_cached_input_tokens = total_cached_input_tokens.saturating_add(r.cached_input_tokens.min(r.input_tokens));
        if r.estimated_cost_usd.is_finite() && r.estimated_cost_usd > 0.0 {
            estimated_spend_usd += r.estimated_cost_usd;
        }
    }
    let cache_hit_rate_pct = if total_input_tokens == 0 {
        0.0
    } else {
        (total_cached_input_tokens as f64 / total_input_tokens as f64) * 100.0
    };
    let total_sessions = records.len();
    CostKpiSummary {
        total_sessions,
        total_turns,
        total_input_tokens,
        total_output_tokens,
        total_cached_input_tokens,
        cache_hit_rate_pct,
        estimated_spend_usd,
        avg_cost_per_session_usd: estimated_spend_usd / total_sessions as f64,
    }
}

/// Time-series point representing remaining quota percentage.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuotaDepletionPoint {
    pub epoch_ms: u64,
    pub remaining_pct: f64,
}

/// Hourly burn bucket for histogram charts.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct HourlyBurnBar {
    /// Start of the UTC hour bucket (epoch ms aligned to 3,600,000 ms).
    pub hour_bucket_epoch_ms: u64,
    /// Total tokens burned during this hour.
    pub total_tokens: u64,
    /// Estimated USD burned during this hour.
    pub estimated_spend_usd: f64,
    /// Number of session records in this hour.
    pub session_count: usize,
}

/// Group session token records into ordered hourly burn buckets.
#[must_use]
pub fn build_hourly_burn_histogram(records: &[SessionTokenRecord]) -> Vec<HourlyBurnBar> {
    const HOUR_MS: u64 = 3_600_000;
    let mut buckets: BTreeMap<u64, HourlyBurnBar> = BTreeMap::new();
    for r in records {
        let bucket = (r.recorded_at_epoch_ms / HOUR_MS) * HOUR_MS;
        let entry = buckets.entry(bucket).or_insert(HourlyBurnBar {
            hour_bucket_epoch_ms: bucket,
            total_tokens: 0,
            estimated_spend_usd: 0.0,
            session_count: 0,
        });
        entry.total_tokens = entry.total_tokens.saturating_add(r.total_tokens());
        if r.estimated_cost_usd.is_finite() && r.estimated_cost_usd > 0.0 {
            entry.estimated_spend_usd += r.estimated_cost_usd;
        }
        entry.session_count += 1;
    }
    buckets.into_values().collect()
}

/// Efficiency ranking row for one session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RankedSessionEfficiency {
    pub session_id: String,
    pub pool_id: String,
    pub estimated_cost_usd: f64,
    pub total_tokens: u64,
    pub cache_hit_rate_pct: f64,
    pub cost_per_turn_usd: f64,
}

/// Rank sessions descending by estimated spend (tie-broken by total tokens and session id).
#[must_use]
pub fn rank_sessions_by_spend(records: &[SessionTokenRecord], limit: usize) -> Vec<RankedSessionEfficiency> {
    let mut ranked: Vec<RankedSessionEfficiency> = records
        .iter()
        .map(|r| {
            let cost =
                if r.estimated_cost_usd.is_finite() && r.estimated_cost_usd > 0.0 { r.estimated_cost_usd } else { 0.0 };
            let cache_hit_rate_pct = if r.input_tokens == 0 {
                0.0
            } else {
                (r.cached_input_tokens.min(r.input_tokens) as f64 / r.input_tokens as f64) * 100.0
            };
            let cost_per_turn_usd = if r.turns == 0 { cost } else { cost / f64::from(r.turns) };
            RankedSessionEfficiency {
                session_id: r.session_id.clone(),
                pool_id: r.pool_id.clone(),
                estimated_cost_usd: cost,
                total_tokens: r.total_tokens(),
                cache_hit_rate_pct,
                cost_per_turn_usd,
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.estimated_cost_usd
            .partial_cmp(&a.estimated_cost_usd)
            .unwrap_or(Ordering::Equal)
            .then_with(|| b.total_tokens.cmp(&a.total_tokens))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    if limit > 0 && ranked.len() > limit {
        ranked.truncate(limit);
    }
    ranked
}

/// Origin scope of a loaded prompt skill / instruction pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillScope {
    Global,
    Personal,
    Project,
    Plugin,
    Catalog,
}

/// Utilization classification for a loaded skill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillUsageTier {
    Heavy,
    Used,
    Mentioned,
    ReadOnlyWaste,
}

/// Raw usage observation for a skill loaded into session context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillObservation {
    pub name: String,
    pub scope: SkillScope,
    pub loaded_tokens: u64,
    pub invocations: u32,
    pub mentioned_count: u32,
}

/// Evaluated audit row for a single skill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillAuditEntry {
    pub name: String,
    pub scope: SkillScope,
    pub loaded_tokens: u64,
    pub invocations: u32,
    pub mentioned_count: u32,
    pub tier: SkillUsageTier,
}

/// Aggregated skill context-waste audit report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillAuditReport {
    pub total_loaded_tokens: u64,
    pub wasted_context_tokens: u64,
    pub entries: Vec<SkillAuditEntry>,
}

/// Classify skills into usage tiers and total wasted context tokens.
#[must_use]
pub fn audit_skills(observations: &[SkillObservation]) -> SkillAuditReport {
    let mut total_loaded_tokens = 0u64;
    let mut wasted_context_tokens = 0u64;
    let mut entries = Vec::with_capacity(observations.len());
    for obs in observations {
        let tier = if obs.invocations >= 3 {
            SkillUsageTier::Heavy
        } else if obs.invocations >= 1 {
            SkillUsageTier::Used
        } else if obs.mentioned_count >= 1 {
            SkillUsageTier::Mentioned
        } else {
            SkillUsageTier::ReadOnlyWaste
        };
        total_loaded_tokens = total_loaded_tokens.saturating_add(obs.loaded_tokens);
        if tier == SkillUsageTier::ReadOnlyWaste {
            wasted_context_tokens = wasted_context_tokens.saturating_add(obs.loaded_tokens);
        }
        entries.push(SkillAuditEntry {
            name: obs.name.clone(),
            scope: obs.scope,
            loaded_tokens: obs.loaded_tokens,
            invocations: obs.invocations,
            mentioned_count: obs.mentioned_count,
            tier,
        });
    }
    SkillAuditReport { total_loaded_tokens, wasted_context_tokens, entries }
}

/// Single diagnostic item evaluated by the tag/session hygiene doctor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorDiagnosticItem {
    pub item_id: String,
    pub category: String,
    pub description: String,
    pub can_auto_clean: bool,
}

/// Structured hygiene report returned by [`run_tag_doctor_dry_run`] and [`apply_tag_doctor_cleanup`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagDoctorDryRunReport {
    pub preview_only: bool,
    pub orphaned_tags: Vec<String>,
    pub unassigned_sessions: Vec<String>,
    pub stale_background_daemons: Vec<String>,
    pub expired_oauth_bindings: Vec<String>,
    pub other_findings: Vec<String>,
}

impl TagDoctorDryRunReport {
    /// Total categorized findings.
    #[must_use]
    pub fn total_findings(&self) -> usize {
        self.orphaned_tags.len()
            + self.unassigned_sessions.len()
            + self.stale_background_daemons.len()
            + self.expired_oauth_bindings.len()
            + self.other_findings.len()
    }
}

fn build_doctor_report(items: &[DoctorDiagnosticItem], preview_only: bool) -> TagDoctorDryRunReport {
    let mut report = TagDoctorDryRunReport { preview_only, ..TagDoctorDryRunReport::default() };
    for item in items {
        if !preview_only && !item.can_auto_clean {
            continue;
        }
        match item.category.as_str() {
            "orphaned_tag" => report.orphaned_tags.push(item.item_id.clone()),
            "unassigned_session" => report.unassigned_sessions.push(item.item_id.clone()),
            "stale_background_daemon" => report.stale_background_daemons.push(item.item_id.clone()),
            "expired_oauth_binding" => report.expired_oauth_bindings.push(item.item_id.clone()),
            _ => report.other_findings.push(item.item_id.clone()),
        }
    }
    report
}

/// Preview all diagnostic findings without mutating anything.
#[must_use]
pub fn run_tag_doctor_dry_run(items: &[DoctorDiagnosticItem]) -> TagDoctorDryRunReport {
    build_doctor_report(items, true)
}

/// Plan the auto-cleanable subset of diagnostic items (`can_auto_clean == true`).
#[must_use]
pub fn apply_tag_doctor_cleanup(items: &[DoctorDiagnosticItem]) -> TagDoctorDryRunReport {
    build_doctor_report(items, false)
}

/// OpenTelemetry-compatible gauge/counter sample.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OtelMetricSample {
    pub metric_name: String,
    pub unit: String,
    pub value: f64,
}

/// Export six core cost & skill-audit metrics using [`DEFAULT_OTEL_METRIC_PREFIX`].
#[must_use]
pub fn export_otel_metrics(summary: &CostKpiSummary, audit: &SkillAuditReport) -> Vec<OtelMetricSample> {
    export_otel_metrics_with_prefix(DEFAULT_OTEL_METRIC_PREFIX, summary, audit)
}

/// Export six core cost & skill-audit metrics with a caller-chosen prefix.
#[must_use]
pub fn export_otel_metrics_with_prefix(
    prefix: &str,
    summary: &CostKpiSummary,
    audit: &SkillAuditReport,
) -> Vec<OtelMetricSample> {
    let p = prefix.trim().trim_end_matches('.');
    let p = if p.is_empty() { DEFAULT_OTEL_METRIC_PREFIX } else { p };
    vec![
        OtelMetricSample {
            metric_name: format!("{p}.cost.estimated_spend_usd"),
            unit: "USD".into(),
            value: summary.estimated_spend_usd,
        },
        OtelMetricSample {
            metric_name: format!("{p}.tokens.input_total"),
            unit: "tokens".into(),
            value: summary.total_input_tokens as f64,
        },
        OtelMetricSample {
            metric_name: format!("{p}.tokens.output_total"),
            unit: "tokens".into(),
            value: summary.total_output_tokens as f64,
        },
        OtelMetricSample {
            metric_name: format!("{p}.cache.hit_rate_pct"),
            unit: "percent".into(),
            value: summary.cache_hit_rate_pct,
        },
        OtelMetricSample {
            metric_name: format!("{p}.sessions.total"),
            unit: "sessions".into(),
            value: summary.total_sessions as f64,
        },
        OtelMetricSample {
            metric_name: format!("{p}.skills.wasted_context_tokens"),
            unit: "tokens".into(),
            value: audit.wasted_context_tokens as f64,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_records(now_ms: u64) -> Vec<SessionTokenRecord> {
        vec![
            SessionTokenRecord {
                session_id: "s-1".into(),
                pool_id: "pool-pro-1".into(),
                tenant_id: Some("t-alpha".into()),
                project_id: Some("proj-a".into()),
                input_tokens: 100_000,
                output_tokens: 20_000,
                cached_input_tokens: 60_000,
                estimated_cost_usd: 2.50,
                turns: 10,
                recorded_at_epoch_ms: now_ms - 1_000,
            },
            SessionTokenRecord {
                session_id: "s-2".into(),
                pool_id: "pool-pro-2".into(),
                tenant_id: Some("t-beta".into()),
                project_id: Some("proj-b".into()),
                input_tokens: 50_000,
                output_tokens: 10_000,
                cached_input_tokens: 15_000,
                estimated_cost_usd: 1.20,
                turns: 4,
                recorded_at_epoch_ms: now_ms - 3_600_000,
            },
        ]
    }

    #[test]
    fn kpi_summary_histogram_ranking_and_otel_export() {
        let now_ms = 1_760_000_000_000_u64;
        let recs = sample_records(now_ms);
        let summary = compute_cost_kpi_summary(CostTimeWindow::TwentyFourHours, &recs, now_ms);
        assert_eq!(summary.total_sessions, 2);
        assert!((summary.estimated_spend_usd - 3.70).abs() < 1e-6);
        assert!((summary.cache_hit_rate_pct - 50.0).abs() < 1e-6);

        let scoped = compute_scoped_cost_kpi_summary(
            CostTimeWindow::TwentyFourHours,
            &BillingEntityScope::Tenant { tenant_id: "t-alpha".into() },
            &recs,
            now_ms,
        );
        assert_eq!(scoped.total_sessions, 1);
        assert!((scoped.estimated_spend_usd - 2.50).abs() < 1e-6);

        let hist = build_hourly_burn_histogram(&recs);
        assert_eq!(hist.len(), 2);

        let ranked = rank_sessions_by_spend(&recs, 1);
        assert_eq!(ranked[0].session_id, "s-1");

        let audit = audit_skills(&[
            SkillObservation {
                name: "active".into(),
                scope: SkillScope::Plugin,
                loaded_tokens: 1_200,
                invocations: 5,
                mentioned_count: 5,
            },
            SkillObservation {
                name: "unused".into(),
                scope: SkillScope::Project,
                loaded_tokens: 3_500,
                invocations: 0,
                mentioned_count: 0,
            },
        ]);
        assert_eq!(audit.wasted_context_tokens, 3_500);

        let otel = export_otel_metrics(&summary, &audit);
        assert_eq!(otel.len(), 6);
        assert_eq!(otel[0].metric_name, "agent_swarm.cost.estimated_spend_usd");
        assert_eq!(otel[5].metric_name, "agent_swarm.skills.wasted_context_tokens");
    }

    #[test]
    fn doctor_dry_run_vs_cleanup() {
        let items = vec![
            DoctorDiagnosticItem {
                item_id: "tag:old".into(),
                category: "orphaned_tag".into(),
                description: "unused".into(),
                can_auto_clean: true,
            },
            DoctorDiagnosticItem {
                item_id: "oauth:expired".into(),
                category: "expired_oauth_binding".into(),
                description: "manual re-auth needed".into(),
                can_auto_clean: false,
            },
        ];
        assert_eq!(run_tag_doctor_dry_run(&items).total_findings(), 2);
        let cleaned = apply_tag_doctor_cleanup(&items);
        assert!(!cleaned.preview_only);
        assert_eq!(cleaned.total_findings(), 1);
    }
}
