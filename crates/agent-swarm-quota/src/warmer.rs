//! Rolling quota-window pre-warmer planner.
//!
//! For subscription pools with rolling 5-hour windows that only start ticking on
//! the first prompt, firing a tiny lightweight warm-up ping shortly before the
//! developer's workday starts shifts the reset boundary earlier so two full
//! windows fit inside one work session.

use serde::{Deserialize, Serialize};

/// Default rolling quota window length (5 hours in minutes).
pub const DEFAULT_ROLLING_WINDOW_MINUTES: u32 = 300;
/// Default cost estimate per warm-up ping (micro-USD, ~$0.0005).
pub const DEFAULT_WARMER_PING_COST_MICRO_USD: u64 = 500;

/// Target pool eligible for scheduled quota window warming.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmerTarget {
    /// Credential/pool identifier.
    pub pool_id: String,
    /// Human-readable label.
    pub label: String,
    /// Lightweight model identifier to ping.
    pub ping_model: String,
    /// Whether this pool currently has an active rolling window running.
    pub window_already_active: bool,
    /// Whether this pool is currently in cooldown / exhausted.
    pub in_cooldown: bool,
    /// Whether warming is enabled for this pool.
    pub enabled: bool,
}

/// Configuration for the quota-window pre-warmer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmerConfig {
    /// Master enable switch.
    pub enabled: bool,
    /// Target workday start time in minutes since midnight local time (e.g. `540` = 09:00).
    pub workday_start_minute_of_day: u16,
    /// How many minutes before workday start to fire the warm-up ping (e.g. `120` = 2h early).
    pub lead_minutes: u16,
    /// Rolling window duration in minutes (default `300` = 5h).
    pub rolling_window_minutes: u32,
    /// Estimated micro-USD cost per warm-up ping.
    pub ping_cost_micro_usd: u64,
    /// Maximum daily warming budget in micro-USD (`0` = unlimited).
    pub daily_budget_cap_micro_usd: u64,
}

impl Default for WarmerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            workday_start_minute_of_day: 9 * 60,
            lead_minutes: 120,
            rolling_window_minutes: DEFAULT_ROLLING_WINDOW_MINUTES,
            ping_cost_micro_usd: DEFAULT_WARMER_PING_COST_MICRO_USD,
            daily_budget_cap_micro_usd: 50_000,
        }
    }
}

/// Outcome of evaluating whether a target should be warmed right now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WarmerDecision {
    /// Fire a tiny ping now; predicted window reset is `predicted_reset_minute_of_day`.
    FirePing { pool_id: String, ping_model: String, predicted_reset_minute_of_day: u16 },
    /// Skip warming this target with a clear reason.
    Skip { pool_id: String, reason: String },
}

/// Planned schedule entry for one pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmerScheduleEntry {
    /// Pool identifier.
    pub pool_id: String,
    /// Minute of day (`0..1440`) when the warm-up ping should fire.
    pub fire_minute_of_day: u16,
    /// Minute of day (`0..1440`) when the warmed window will reset.
    pub predicted_reset_minute_of_day: u16,
    /// Decision at the evaluated minute of day.
    pub decision: WarmerDecision,
}

/// Compute the minute of day (`0..1440`) at which a warm-up ping should fire,
/// wrapping cleanly across midnight.
#[must_use]
pub fn compute_warmer_fire_minute(workday_start_minute_of_day: u16, lead_minutes: u16) -> u16 {
    let start = i32::from(workday_start_minute_of_day % 1440);
    let lead = i32::from(lead_minutes % 1440);
    ((start - lead).rem_euclid(1440)) as u16
}

/// Evaluate whether `target` should receive a warm-up ping at `current_minute_of_day`.
#[must_use]
pub fn evaluate_warmer_window(
    target: &WarmerTarget,
    cfg: &WarmerConfig,
    current_minute_of_day: u16,
    spent_today_micro_usd: u64,
) -> WarmerDecision {
    if !cfg.enabled || !target.enabled {
        return WarmerDecision::Skip { pool_id: target.pool_id.clone(), reason: "warmer disabled".into() };
    }
    if target.window_already_active {
        return WarmerDecision::Skip {
            pool_id: target.pool_id.clone(),
            reason: "rolling window already active".into(),
        };
    }
    if target.in_cooldown {
        return WarmerDecision::Skip { pool_id: target.pool_id.clone(), reason: "pool currently in cooldown".into() };
    }
    if cfg.daily_budget_cap_micro_usd > 0
        && spent_today_micro_usd.saturating_add(cfg.ping_cost_micro_usd) > cfg.daily_budget_cap_micro_usd
    {
        return WarmerDecision::Skip {
            pool_id: target.pool_id.clone(),
            reason: "daily warmer budget cap reached".into(),
        };
    }

    let fire_min = compute_warmer_fire_minute(cfg.workday_start_minute_of_day, cfg.lead_minutes);
    let cur = current_minute_of_day % 1440;
    let end = cfg.workday_start_minute_of_day % 1440;
    let in_window = if fire_min <= end { cur >= fire_min && cur <= end } else { cur >= fire_min || cur <= end };

    if !in_window {
        return WarmerDecision::Skip {
            pool_id: target.pool_id.clone(),
            reason: format!("outside pre-workday warm window ({fire_min}..={end})"),
        };
    }

    let reset_min = ((u64::from(cur) + u64::from(cfg.rolling_window_minutes)) % 1440) as u16;
    WarmerDecision::FirePing {
        pool_id: target.pool_id.clone(),
        ping_model: target.ping_model.clone(),
        predicted_reset_minute_of_day: reset_min,
    }
}

/// Plan warming decisions across a slice of candidate pools while respecting
/// the shared daily budget cap.
#[must_use]
pub fn plan_warmer_schedule(
    targets: &[WarmerTarget],
    cfg: &WarmerConfig,
    current_minute_of_day: u16,
    initial_spent_today_micro_usd: u64,
) -> Vec<WarmerScheduleEntry> {
    let fire_minute_of_day = compute_warmer_fire_minute(cfg.workday_start_minute_of_day, cfg.lead_minutes);
    let mut spent = initial_spent_today_micro_usd;
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        let decision = evaluate_warmer_window(target, cfg, current_minute_of_day, spent);
        let predicted_reset = match &decision {
            WarmerDecision::FirePing { predicted_reset_minute_of_day, .. } => {
                spent = spent.saturating_add(cfg.ping_cost_micro_usd);
                *predicted_reset_minute_of_day
            }
            WarmerDecision::Skip { .. } => {
                ((u64::from(fire_minute_of_day) + u64::from(cfg.rolling_window_minutes)) % 1440) as u16
            }
        };
        out.push(WarmerScheduleEntry {
            pool_id: target.pool_id.clone(),
            fire_minute_of_day,
            predicted_reset_minute_of_day: predicted_reset,
            decision,
        });
    }
    out
}

/// Estimate total micro-USD spend for a planned schedule batch.
#[must_use]
pub fn estimate_warmer_cost_micro_usd(entries: &[WarmerScheduleEntry], cfg: &WarmerConfig) -> u64 {
    let count = entries.iter().filter(|e| matches!(e.decision, WarmerDecision::FirePing { .. })).count() as u64;
    count.saturating_mul(cfg.ping_cost_micro_usd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_warmer_fires_inside_window_and_respects_budget_cap() {
        let cfg = WarmerConfig {
            enabled: true,
            workday_start_minute_of_day: 9 * 60,
            lead_minutes: 120,
            rolling_window_minutes: 300,
            ping_cost_micro_usd: 500,
            daily_budget_cap_micro_usd: 600,
        };
        let targets = vec![
            WarmerTarget {
                pool_id: "p1".into(),
                label: "Primary".into(),
                ping_model: "fast-mini".into(),
                window_already_active: false,
                in_cooldown: false,
                enabled: true,
            },
            WarmerTarget {
                pool_id: "p2".into(),
                label: "Secondary".into(),
                ping_model: "fast-mini".into(),
                window_already_active: false,
                in_cooldown: false,
                enabled: true,
            },
        ];
        // 07:30 = 450m is inside 07:00..=09:00 window.
        let plan = plan_warmer_schedule(&targets, &cfg, 450, 0);
        assert!(matches!(plan[0].decision, WarmerDecision::FirePing { predicted_reset_minute_of_day: 750, .. }));
        assert!(matches!(plan[1].decision, WarmerDecision::Skip { .. }));
        assert_eq!(estimate_warmer_cost_micro_usd(&plan, &cfg), 500);
    }

    #[test]
    fn midnight_wrap_window_works() {
        assert_eq!(compute_warmer_fire_minute(30, 90), 1380); // 23:00
    }
}
