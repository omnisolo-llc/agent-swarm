//! Pure quota-reset auto-retry state machine & probe evaluation helpers.
//!
//! Tracks tasks deferred due to quota exhaustion, coordinates probe cadence
//! against external daemon leases (preventing duplicate concurrent probes),
//! and evaluates probe outputs into deterministic next actions.

use crate::frames::QuotaFrameParser;
use serde::{Deserialize, Serialize};

/// Lifecycle state of an auto-retry entry waiting on quota recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoRetryTaskStatus {
    /// Waiting until `resume_at_epoch_ms` before probing or resuming.
    WaitingReset,
    /// Quota probe indicated capacity is available; ready to resume.
    ReadyToResume,
    /// Task has been dispatched back to the runtime.
    Resumed,
    /// Exhausted retry cap or cancelled by operator.
    Abandoned,
}

/// Persisted state for a single deferred task awaiting quota recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRetryTaskEntry {
    /// Stable task or session identifier.
    pub task_id: String,
    /// Provider / harness identifier.
    pub provider_id: String,
    /// Optional profile / credential slot identifier.
    pub slot_id: Option<String>,
    /// Predicted reset timestamp (ms since Unix epoch).
    pub resume_at_epoch_ms: u64,
    /// Timestamp of the most recent probe attempt (ms since Unix epoch).
    pub last_probe_at_epoch_ms: Option<u64>,
    /// Minimum interval between probes (ms).
    pub probe_interval_ms: u64,
    /// Total retry attempts performed so far.
    pub retry_count: u32,
    /// Maximum retry attempts allowed.
    pub max_retries: u32,
    /// Current status.
    pub status: AutoRetryTaskStatus,
    /// Last redacted error or probe summary.
    pub last_reason: Option<String>,
}

/// Collection of queued auto-retry tasks plus optional external coordinator lease.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRetryPlanState {
    /// Active retry entries.
    pub tasks: Vec<AutoRetryTaskEntry>,
    /// Identifier of an external process currently holding the probe lease.
    pub external_lease_owner: Option<String>,
    /// Expiry timestamp of the external lease (ms since Unix epoch).
    pub external_lease_expires_at_ms: Option<u64>,
}

/// Result of evaluating a lightweight quota recovery probe's output text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ProbeEvaluation {
    /// Probe succeeded and no quota-exhaustion markers were detected.
    QuotaAvailable,
    /// Probe hit quota exhaustion again; back off until `next_retry_at_epoch_ms`.
    StillExhausted { next_retry_at_epoch_ms: u64, reason: String },
    /// Probe failed with a non-quota transient error; re-probe after `backoff_ms`.
    TransientProbeError { backoff_ms: u64, reason: String },
}

/// Compute a canonical deduplication key for a `(provider_id, slot_id)` reset bucket.
#[must_use]
pub fn reset_key(provider_id: &str, slot_id: Option<&str>) -> String {
    let prov = provider_id.trim().to_ascii_lowercase();
    match slot_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(slot) => format!("{prov}::{}", slot.to_ascii_lowercase()),
        None => format!("{prov}::default"),
    }
}

/// Return `true` when an external probe coordinator holds an unexpired lease at `now_ms`.
#[must_use]
pub fn is_external_lease_active(state: &AutoRetryPlanState, now_ms: u64) -> bool {
    state.external_lease_owner.as_deref().is_some_and(|o| !o.trim().is_empty())
        && state.external_lease_expires_at_ms.is_some_and(|exp| now_ms < exp)
}

/// Return `true` when `entry` is due for a recovery probe at `now_ms`.
#[must_use]
pub fn is_probe_due(entry: &AutoRetryTaskEntry, now_ms: u64) -> bool {
    if entry.status != AutoRetryTaskStatus::WaitingReset {
        return false;
    }
    if entry.max_retries > 0 && entry.retry_count >= entry.max_retries {
        return false;
    }
    if now_ms < entry.resume_at_epoch_ms {
        return false;
    }
    let interval = entry.probe_interval_ms.max(5_000);
    entry.last_probe_at_epoch_ms.is_none_or(|last| now_ms.saturating_sub(last) >= interval)
}

/// Evaluate raw probe output and exit success into a [`ProbeEvaluation`].
#[must_use]
pub fn evaluate_probe_text(probe_succeeded: bool, output_text: &str, now_ms: u64) -> ProbeEvaluation {
    if let Some(frame) = QuotaFrameParser::parse_text(output_text, now_ms) {
        return ProbeEvaluation::StillExhausted { next_retry_at_epoch_ms: frame.reset_at_ms, reason: frame.reason };
    }
    if probe_succeeded {
        ProbeEvaluation::QuotaAvailable
    } else {
        let trimmed = output_text.trim();
        ProbeEvaluation::TransientProbeError {
            backoff_ms: 30_000,
            reason: if trimmed.is_empty() {
                "probe command exited non-zero".into()
            } else {
                trimmed.chars().take(240).collect()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_due_and_lease_checks_behave_deterministically() {
        let entry = AutoRetryTaskEntry {
            task_id: "t-1".into(),
            provider_id: "codex".into(),
            slot_id: Some("acct-1".into()),
            resume_at_epoch_ms: 100_000,
            last_probe_at_epoch_ms: None,
            probe_interval_ms: 30_000,
            retry_count: 0,
            max_retries: 3,
            status: AutoRetryTaskStatus::WaitingReset,
            last_reason: None,
        };
        assert_eq!(reset_key("Codex", Some("Acct-1")), "codex::acct-1");
        assert!(!is_probe_due(&entry, 99_999));
        assert!(is_probe_due(&entry, 100_000));

        let state = AutoRetryPlanState {
            tasks: vec![entry],
            external_lease_owner: Some("daemon-1".into()),
            external_lease_expires_at_ms: Some(120_000),
        };
        assert!(is_external_lease_active(&state, 119_000));
        assert!(!is_external_lease_active(&state, 120_000));
    }

    #[test]
    fn evaluates_probe_text_for_available_exhausted_and_transient() {
        let now = 1_764_000_000_000;
        assert_eq!(evaluate_probe_text(true, "pong", now), ProbeEvaluation::QuotaAvailable);
        assert!(matches!(
            evaluate_probe_text(false, "429 RESOURCE_EXHAUSTED retry after 45s", now),
            ProbeEvaluation::StillExhausted { next_retry_at_epoch_ms, .. } if next_retry_at_epoch_ms == now + 45_000
        ));
        assert!(matches!(
            evaluate_probe_text(false, "temporary DNS failure", now),
            ProbeEvaluation::TransientProbeError { backoff_ms: 30_000, .. }
        ));
    }
}
