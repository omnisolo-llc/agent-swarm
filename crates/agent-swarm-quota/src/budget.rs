//! Deterministic per-session token, turn, and cost budget guardrails.
//!
//! Provides lightweight threshold evaluation (`Continue`, `Warn`, `Compress`,
//! `Stop`) suitable for embedded agent loops and server middleware without I/O.

use serde::{Deserialize, Serialize};

/// Default warning utilization percentage (`70%`).
pub const DEFAULT_WARN_PCT: f64 = 70.0;
/// Default context-compression trigger utilization percentage (`85%`).
pub const DEFAULT_COMPRESS_PCT: f64 = 85.0;

/// Action recommended by [`check_token_budget`] or [`BudgetTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAction {
    /// Budget is comfortably within limits.
    Continue,
    /// Approaching limit; emit warning / telemetry.
    Warn,
    /// High utilization; compact/compress context before next turn.
    Compress,
    /// Limit reached or exceeded; stop execution cleanly.
    Stop,
}

/// Evaluation snapshot returned by [`check_token_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct TokenBudgetDecision {
    /// Recommended action.
    pub action: BudgetAction,
    /// Tokens consumed so far.
    pub used_tokens: u64,
    /// Configured token limit (`0` means unlimited).
    pub limit_tokens: u64,
    /// Utilization percentage (`0.0..=100.0+`).
    pub utilization_pct: f64,
}

fn ratio_reaches_pct(used: u64, limit: u64, pct: f64, default_pct: f64) -> bool {
    if limit == 0 {
        return false;
    }
    let p = if pct.is_finite() { pct.clamp(0.0, 100.0) } else { default_pct };
    let bps = (p * 100.0).round() as u128; // 0..=10_000 (0.01% steps)
    u128::from(used) * 10_000 >= u128::from(limit) * bps
}

/// Evaluate token budget utilization against warn, compress, and hard-stop thresholds.
#[must_use]
pub fn check_token_budget(
    used_tokens: u64,
    limit_tokens: u64,
    warn_pct: f64,
    compress_pct: f64,
) -> TokenBudgetDecision {
    if limit_tokens == 0 {
        return TokenBudgetDecision { action: BudgetAction::Continue, used_tokens, limit_tokens, utilization_pct: 0.0 };
    }
    let utilization_pct = (used_tokens as f64 / limit_tokens as f64) * 100.0;
    let action = if used_tokens >= limit_tokens {
        BudgetAction::Stop
    } else if ratio_reaches_pct(used_tokens, limit_tokens, compress_pct, DEFAULT_COMPRESS_PCT) {
        BudgetAction::Compress
    } else if ratio_reaches_pct(used_tokens, limit_tokens, warn_pct, DEFAULT_WARN_PCT) {
        BudgetAction::Warn
    } else {
        BudgetAction::Continue
    };
    TokenBudgetDecision { action, used_tokens, limit_tokens, utilization_pct }
}

/// Stateful per-session tracker for tokens, turns, and micro-USD cost limits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BudgetTracker {
    /// Maximum total tokens allowed (`0` = unlimited).
    pub max_tokens: u64,
    /// Maximum turns allowed (`0` = unlimited).
    pub max_turns: u32,
    /// Maximum cost in micro-USD allowed (`0` = unlimited).
    pub max_cost_micro_usd: u64,
    /// Warning utilization percentage.
    pub warn_pct: f64,
    /// Compression utilization percentage.
    pub compress_pct: f64,
    /// Accumulated tokens consumed.
    pub used_tokens: u64,
    /// Accumulated turns executed.
    pub used_turns: u32,
    /// Accumulated cost in micro-USD.
    pub used_cost_micro_usd: u64,
}

impl Default for BudgetTracker {
    fn default() -> Self {
        Self {
            max_tokens: 0,
            max_turns: 0,
            max_cost_micro_usd: 0,
            warn_pct: DEFAULT_WARN_PCT,
            compress_pct: DEFAULT_COMPRESS_PCT,
            used_tokens: 0,
            used_turns: 0,
            used_cost_micro_usd: 0,
        }
    }
}

impl BudgetTracker {
    /// Create a tracker enforcing token, turn, and optional micro-USD ceilings.
    #[must_use]
    pub fn new(max_tokens: u64, max_turns: u32, max_cost_micro_usd: u64) -> Self {
        Self { max_tokens, max_turns, max_cost_micro_usd, ..Self::default() }
    }

    /// Record one completed turn's token and cost usage and return the resulting action.
    pub fn record_turn(&mut self, tokens: u64, cost_micro_usd: u64) -> BudgetAction {
        self.used_tokens = self.used_tokens.saturating_add(tokens);
        self.used_turns = self.used_turns.saturating_add(1);
        self.used_cost_micro_usd = self.used_cost_micro_usd.saturating_add(cost_micro_usd);
        self.evaluate()
    }

    /// Evaluate the strictest [`BudgetAction`] across token, turn, and cost limits.
    #[must_use]
    pub fn evaluate(&self) -> BudgetAction {
        if (self.max_turns > 0 && self.used_turns >= self.max_turns)
            || (self.max_cost_micro_usd > 0 && self.used_cost_micro_usd >= self.max_cost_micro_usd)
        {
            return BudgetAction::Stop;
        }
        let token_action =
            check_token_budget(self.used_tokens, self.max_tokens, self.warn_pct, self.compress_pct).action;
        if token_action == BudgetAction::Stop {
            return BudgetAction::Stop;
        }
        let cost_warn =
            ratio_reaches_pct(self.used_cost_micro_usd, self.max_cost_micro_usd, self.warn_pct, DEFAULT_WARN_PCT);
        match (token_action, cost_warn) {
            (BudgetAction::Compress, _) => BudgetAction::Compress,
            (BudgetAction::Warn, _) | (BudgetAction::Continue, true) => BudgetAction::Warn,
            (BudgetAction::Continue, false) => BudgetAction::Continue,
            (BudgetAction::Stop, _) => BudgetAction::Stop,
        }
    }

    /// Remaining tokens before hard stop (`None` when unlimited).
    #[must_use]
    pub fn remaining_tokens(&self) -> Option<u64> {
        (self.max_tokens > 0).then(|| self.max_tokens.saturating_sub(self.used_tokens))
    }

    /// Remaining turns before hard stop (`None` when unlimited).
    #[must_use]
    pub fn remaining_turns(&self) -> Option<u32> {
        (self.max_turns > 0).then(|| self.max_turns.saturating_sub(self.used_turns))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_budget_thresholds_progress_cleanly() {
        assert_eq!(check_token_budget(50_000, 100_000, 70.0, 85.0).action, BudgetAction::Continue);
        assert_eq!(check_token_budget(72_000, 100_000, 70.0, 85.0).action, BudgetAction::Warn);
        assert_eq!(check_token_budget(88_000, 100_000, 70.0, 85.0).action, BudgetAction::Compress);
        assert_eq!(check_token_budget(100_000, 100_000, 70.0, 85.0).action, BudgetAction::Stop);
        assert_eq!(check_token_budget(999_999, 0, 70.0, 85.0).action, BudgetAction::Continue);
    }

    #[test]
    fn tracker_enforces_tokens_turns_and_cost() {
        let mut tracker = BudgetTracker::new(100_000, 5, 1_000_000);
        assert_eq!(tracker.record_turn(40_000, 200_000), BudgetAction::Continue);
        assert_eq!(tracker.record_turn(35_000, 200_000), BudgetAction::Warn);
        assert_eq!(tracker.record_turn(15_000, 200_000), BudgetAction::Compress);
        assert_eq!(tracker.remaining_tokens(), Some(10_000));
        assert_eq!(tracker.record_turn(5_000, 500_000), BudgetAction::Stop);
    }
}
