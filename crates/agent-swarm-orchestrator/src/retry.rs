//! Bounded automatic task-level retry policy for recoverable orchestrator errors.
//!
//! Retries are capped by:
//! 1. `max_retries` (0 disables automatic task retries),
//! 2. `total_budget_ms` (wall-clock retry budget measured from the first failure),
//! 3. `min_remaining_ms` before the task's `deadline` *after* the backoff sleep,
//!    guaranteeing a retry is never launched without enough headroom to finish
//!    within the caller's timeout or before the next scheduled run.

use agent_swarm_core::SwarmError;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;

/// Default maximum automatic retries after the initial attempt.
pub const DEFAULT_TASK_MAX_RETRIES: u32 = 2;
/// Default initial backoff delay (ms) before the first retry.
pub const DEFAULT_TASK_RETRY_BASE_DELAY_MS: u64 = 2_000;
/// Default ceiling on any single retry backoff delay (ms).
pub const DEFAULT_TASK_RETRY_MAX_DELAY_MS: u64 = 15_000;
/// Default maximum wall-clock retry budget (ms) measured from the first failure.
pub const DEFAULT_TASK_RETRY_TOTAL_BUDGET_MS: u64 = 60_000;
/// Default minimum remaining task deadline headroom (ms) required *after* the
/// backoff sleep to launch another attempt.
pub const DEFAULT_TASK_RETRY_MIN_REMAINING_MS: u64 = 15_000;

/// Bounded retry configuration for recoverable task failures inside
/// [`SwarmOrchestrator`](crate::SwarmOrchestrator).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskRetryPolicy {
    /// Maximum retries after the initial attempt (`0` disables retries).
    pub max_retries: u32,
    /// Initial exponential backoff delay in milliseconds.
    pub base_delay_ms: u64,
    /// Maximum backoff delay in milliseconds for any single retry.
    pub max_delay_ms: u64,
    /// Total wall-clock retry budget (ms) measured from the first failure.
    pub total_budget_ms: u64,
    /// Minimum remaining time before the task deadline (ms) required *after*
    /// sleeping the backoff delay so late retries do not collide with caller
    /// timeouts or the next scheduled run.
    pub min_remaining_ms: u64,
}

impl Default for TaskRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_TASK_MAX_RETRIES,
            base_delay_ms: DEFAULT_TASK_RETRY_BASE_DELAY_MS,
            max_delay_ms: DEFAULT_TASK_RETRY_MAX_DELAY_MS,
            total_budget_ms: DEFAULT_TASK_RETRY_TOTAL_BUDGET_MS,
            min_remaining_ms: DEFAULT_TASK_RETRY_MIN_REMAINING_MS,
        }
    }
}

impl TaskRetryPolicy {
    /// Returns a policy with automatic task retries disabled.
    #[must_use]
    pub fn disabled() -> Self {
        Self { max_retries: 0, ..Self::default() }
    }

    /// Evaluate whether another retry attempt should be scheduled.
    ///
    /// * `retries_made` — number of retries already executed (`0` after the initial attempt fails).
    /// * `elapsed_since_first_failure_ms` — wall-clock ms since the first recoverable failure.
    /// * `remaining_before_deadline_ms` — wall-clock ms remaining until the task's hard `deadline`.
    /// * `min_delay_ms` — optional floor delay (e.g. a short `retry_after_ms` hint).
    /// * `jitter_seed` — deterministic seed (e.g. hashed task id) to spread concurrent retries.
    #[must_use]
    pub fn next(
        &self,
        retries_made: u32,
        elapsed_since_first_failure_ms: u64,
        remaining_before_deadline_ms: u64,
        min_delay_ms: Option<u64>,
        jitter_seed: u64,
    ) -> TaskRetryDecision {
        if self.max_retries == 0 {
            return TaskRetryDecision::Disabled;
        }
        if retries_made >= self.max_retries {
            return TaskRetryDecision::AttemptsExhausted;
        }
        let budget_remaining = self.total_budget_ms.saturating_sub(elapsed_since_first_failure_ms);
        if budget_remaining == 0 {
            return TaskRetryDecision::BudgetExhausted;
        }

        let max_delay = self.max_delay_ms.max(self.base_delay_ms);
        let shift = retries_made.min(32);
        let exp = self.base_delay_ms.saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX));
        let base = exp.min(max_delay);
        let jitter_cap = base / 5;
        let jitter = if jitter_cap > 0 {
            splitmix64(jitter_seed ^ u64::from(retries_made).wrapping_mul(0x9E37_79B9_7F4A_7C15)) % (jitter_cap + 1)
        } else {
            0
        };
        let mut delay_ms = base.saturating_add(jitter).min(max_delay);

        if let Some(hint_ms) = min_delay_ms {
            if hint_ms > max_delay || hint_ms > budget_remaining {
                return TaskRetryDecision::BudgetExhausted;
            }
            delay_ms = delay_ms.max(hint_ms);
        }
        delay_ms = delay_ms.min(budget_remaining);

        let required_ms = delay_ms.saturating_add(self.min_remaining_ms);
        if remaining_before_deadline_ms < required_ms {
            return TaskRetryDecision::DeadlineInsufficient { remaining_ms: remaining_before_deadline_ms, required_ms };
        }

        TaskRetryDecision::Retry { attempt: retries_made + 1, delay_ms }
    }
}

/// Decision produced by [`TaskRetryPolicy::next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum TaskRetryDecision {
    /// Sleep `delay_ms` and launch retry `attempt` (1-indexed).
    Retry {
        /// 1-indexed retry count (`1..=max_retries`).
        attempt: u32,
        /// Backoff sleep duration in milliseconds before the retry starts.
        delay_ms: u64,
    },
    /// Automatic task retries are disabled (`max_retries == 0`).
    Disabled,
    /// `max_retries` already reached.
    AttemptsExhausted,
    /// `total_budget_ms` (or retry-after hint ceiling) exceeded.
    BudgetExhausted,
    /// Remaining time before the task deadline is insufficient for backoff + execution headroom.
    DeadlineInsufficient {
        /// Remaining ms before task deadline.
        remaining_ms: u64,
        /// Minimum required ms (`delay_ms + min_remaining_ms`).
        required_ms: u64,
    },
}

/// Classification of whether a [`SwarmError`] is recoverable by retrying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverableVerdict {
    /// Recoverable transient/lifecycle/harness/capacity failure.
    Recoverable {
        /// Optional minimum sleep duration hinted by the upstream error.
        min_delay_ms: Option<u64>,
    },
    /// Permanent, caller, policy, auth, cancellation, or deadline error — fail fast.
    NonRecoverable,
}

/// Classify a [`SwarmError`] for automatic task-level retry.
///
/// Fails closed on cancellation, timeout, auth, policy, budget, concurrency conflict,
/// and invalid-request errors while marking transient harness/protocol/sandbox/IO/capacity
/// failures as recoverable.
#[must_use]
pub fn classify_recoverable_error(err: &SwarmError) -> RecoverableVerdict {
    match err {
        SwarmError::Cancelled
        | SwarmError::Timeout(_)
        | SwarmError::InvalidRequest(_)
        | SwarmError::Unauthorized
        | SwarmError::BudgetExceeded { .. }
        | SwarmError::TierPolicyViolation { .. }
        | SwarmError::EgressBlocked(_)
        | SwarmError::Unsupported(_)
        | SwarmError::StaleFence { .. }
        | SwarmError::SessionNotFound(_)
        | SwarmError::SessionBusy(_)
        | SwarmError::Serde(_)
        | SwarmError::QueueFull { .. } => RecoverableVerdict::NonRecoverable,

        SwarmError::QuotaExhausted { retry_after_ms } => match *retry_after_ms {
            Some(ms) if ms > 0 => RecoverableVerdict::Recoverable { min_delay_ms: Some(ms) },
            _ => RecoverableVerdict::NonRecoverable,
        },

        SwarmError::NoCapacity(msg) => {
            if is_permanent_no_capacity(msg) {
                RecoverableVerdict::NonRecoverable
            } else {
                RecoverableVerdict::Recoverable { min_delay_ms: None }
            }
        }

        SwarmError::Harness(msg) | SwarmError::Protocol(msg) | SwarmError::Sandbox(msg) => {
            if is_non_recoverable_message(msg) {
                RecoverableVerdict::NonRecoverable
            } else {
                RecoverableVerdict::Recoverable { min_delay_ms: None }
            }
        }

        SwarmError::Io(io_err) => match io_err.kind() {
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::UnexpectedEof => RecoverableVerdict::Recoverable { min_delay_ms: None },
            _ => RecoverableVerdict::NonRecoverable,
        },
    }
}

/// Deterministic 64-bit seed derived from a task id string for jitter spread.
#[must_use]
pub fn task_jitter_seed(task_id: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in task_id.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn is_permanent_no_capacity(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("lacks required capabilities")
        || low.contains("no eligible harness")
        || low.contains("no registered driver")
        || low.contains("queue closed")
}

fn is_non_recoverable_message(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    const PERMANENT_MARKERS: &[&str] = &[
        "http 401",
        "status 401",
        "code 401",
        "401 unauthorized",
        "unauthorized",
        "invalid_api_key",
        "invalid api key",
        "authentication failed",
        "http 403",
        "status 403",
        "code 403",
        "403 forbidden",
        "permission denied",
        "access denied",
        "egress blocked",
        "invalid_request_error",
        "context_length_exceeded",
        "executable file not found",
        "no such file or directory",
        "not a directory",
        "unsupported model",
        "model_not_found",
    ];
    PERMANENT_MARKERS.iter().any(|m| low.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::{FenceToken, SandboxTier, SessionId};

    #[test]
    fn exponential_backoff_respects_attempt_limit_budget_and_deadline_headroom() {
        let policy = TaskRetryPolicy {
            max_retries: 3,
            base_delay_ms: 1_000,
            max_delay_ms: 5_000,
            total_budget_ms: 10_000,
            min_remaining_ms: 5_000,
        };
        let seed = task_jitter_seed("tsk_abc");

        match policy.next(0, 0, 30_000, None, seed) {
            TaskRetryDecision::Retry { attempt: 1, delay_ms } => {
                assert!((1_000..=1_200).contains(&delay_ms), "unexpected attempt 1 delay: {delay_ms}");
            }
            other => panic!("expected Retry attempt 1, got {other:?}"),
        }
        match policy.next(1, 1_500, 28_000, None, seed) {
            TaskRetryDecision::Retry { attempt: 2, delay_ms } => {
                assert!((2_000..=2_400).contains(&delay_ms), "unexpected attempt 2 delay: {delay_ms}");
            }
            other => panic!("expected Retry attempt 2, got {other:?}"),
        }
        match policy.next(2, 4_000, 24_000, None, seed) {
            TaskRetryDecision::Retry { attempt: 3, delay_ms } => {
                assert!((4_000..=4_800).contains(&delay_ms), "unexpected attempt 3 delay: {delay_ms}");
            }
            other => panic!("expected Retry attempt 3, got {other:?}"),
        }
        assert_eq!(policy.next(3, 8_000, 20_000, None, seed), TaskRetryDecision::AttemptsExhausted);
        assert_eq!(policy.next(0, 10_000, 30_000, None, seed), TaskRetryDecision::BudgetExhausted);

        // Insufficient deadline headroom prevents colliding with the next scheduled run.
        match policy.next(0, 0, 5_500, None, seed) {
            TaskRetryDecision::DeadlineInsufficient { remaining_ms: 5_500, required_ms } => {
                assert!(required_ms >= 6_000);
            }
            other => panic!("expected DeadlineInsufficient, got {other:?}"),
        }

        // Disabled policy never retries.
        assert_eq!(TaskRetryPolicy::disabled().next(0, 0, 60_000, None, seed), TaskRetryDecision::Disabled);
    }

    #[test]
    fn quota_retry_after_hint_retries_only_when_short_and_within_budget() {
        let policy = TaskRetryPolicy::default();
        let seed = task_jitter_seed("tsk_q");
        match policy.next(0, 0, 120_000, Some(5_000), seed) {
            TaskRetryDecision::Retry { attempt: 1, delay_ms } => assert_eq!(delay_ms, 5_000),
            other => panic!("expected short quota hint retry, got {other:?}"),
        }
        // Long cooldown (e.g. 78h) exceeds max_delay_ms -> fails fast without sleeping.
        assert_eq!(policy.next(0, 0, 120_000, Some(78 * 3_600_000), seed), TaskRetryDecision::BudgetExhausted);
    }

    #[test]
    fn error_classification_separates_recoverable_from_permanent_failures() {
        assert_eq!(
            classify_recoverable_error(&SwarmError::Harness("HTTP 503 Service Unavailable: No capacity".into())),
            RecoverableVerdict::Recoverable { min_delay_ms: None }
        );
        assert_eq!(
            classify_recoverable_error(&SwarmError::Protocol("unexpected EOF reading ACP stdout".into())),
            RecoverableVerdict::Recoverable { min_delay_ms: None }
        );
        assert_eq!(
            classify_recoverable_error(&SwarmError::Sandbox("slot `slot-1` vanished".into())),
            RecoverableVerdict::Recoverable { min_delay_ms: None }
        );
        assert_eq!(
            classify_recoverable_error(&SwarmError::NoCapacity("no free slot for harness `acp_v1`".into())),
            RecoverableVerdict::Recoverable { min_delay_ms: None }
        );
        assert_eq!(
            classify_recoverable_error(&SwarmError::Io(std::io::Error::new(ErrorKind::ConnectionReset, "reset"))),
            RecoverableVerdict::Recoverable { min_delay_ms: None }
        );
        assert_eq!(
            classify_recoverable_error(&SwarmError::QuotaExhausted { retry_after_ms: Some(3_000) }),
            RecoverableVerdict::Recoverable { min_delay_ms: Some(3_000) }
        );

        // Non-recoverable / terminal / auth / policy / caller errors fail fast.
        for err in [
            SwarmError::Cancelled,
            SwarmError::Timeout(420_000),
            SwarmError::InvalidRequest("empty prompt".into()),
            SwarmError::Unauthorized,
            SwarmError::BudgetExceeded { requested_micro_usd: 10, remaining_micro_usd: 5 },
            SwarmError::TierPolicyViolation { required: SandboxTier::Container, offered: SandboxTier::LocalProcess },
            SwarmError::EgressBlocked("blocked.example.com".into()),
            SwarmError::Unsupported("foo".into()),
            SwarmError::StaleFence { session: SessionId::new("s1"), presented: FenceToken(1), current: FenceToken(2) },
            SwarmError::SessionNotFound(SessionId::new("s1")),
            SwarmError::SessionBusy(SessionId::new("s1")),
            SwarmError::QueueFull { capacity: 16 },
            SwarmError::QuotaExhausted { retry_after_ms: None },
            SwarmError::NoCapacity("harness `acp_v1` lacks required capabilities".into()),
            SwarmError::Harness("HTTP 401 Unauthorized: invalid_api_key".into()),
            SwarmError::Harness("HTTP 403 Forbidden: unsupported region".into()),
            SwarmError::Harness("executable file not found in $PATH".into()),
            SwarmError::Io(std::io::Error::new(ErrorKind::PermissionDenied, "denied")),
        ] {
            assert_eq!(
                classify_recoverable_error(&err),
                RecoverableVerdict::NonRecoverable,
                "error `{err}` must be NonRecoverable"
            );
        }
    }
}
