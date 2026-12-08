//! Typed, fail-closed errors with stable wire codes.

use crate::ids::{FenceToken, SessionId};
use crate::sandbox::SandboxTier;

/// Result alias using [`SwarmError`].
pub type Result<T, E = SwarmError> = std::result::Result<T, E>;

/// Every failure surfaced by agent-swarm.
#[derive(Debug, thiserror::Error)]
pub enum SwarmError {
    /// `ReuseSession` target does not exist (and policy says fail).
    #[error("session not found: {0}")]
    SessionNotFound(SessionId),
    /// Caller presented an outdated fence.
    #[error("stale fence for session {session}: presented {presented}, current {current}")]
    StaleFence {
        /// Session.
        session: SessionId,
        /// Fence presented by the caller.
        presented: FenceToken,
        /// Current fence.
        current: FenceToken,
    },
    /// Session is currently executing another turn.
    #[error("session busy: {0}")]
    SessionBusy(SessionId),
    /// No slot / harness can serve the request.
    #[error("no capacity: {0}")]
    NoCapacity(String),
    /// Bounded queue is full (backpressure).
    #[error("queue full (capacity {capacity})")]
    QueueFull {
        /// Queue capacity.
        capacity: usize,
    },
    /// All credential slots are exhausted.
    #[error("quota exhausted{}", retry_after_ms.map(|ms| format!(" (retry after {ms} ms)")).unwrap_or_default())]
    QuotaExhausted {
        /// Earliest retry hint.
        retry_after_ms: Option<u64>,
    },
    /// Budget reservation failed.
    #[error("budget exceeded: requested {requested_micro_usd} micro-USD, remaining {remaining_micro_usd}")]
    BudgetExceeded {
        /// Requested reservation.
        requested_micro_usd: u64,
        /// Remaining budget.
        remaining_micro_usd: u64,
    },
    /// Sandbox tier policy violation (fail-closed).
    #[error("tier policy violation: required >= {required:?}, offered {offered:?}")]
    TierPolicyViolation {
        /// Required minimum tier.
        required: SandboxTier,
        /// Offered tier.
        offered: SandboxTier,
    },
    /// Harness driver failure.
    #[error("harness error: {0}")]
    Harness(String),
    /// Wire protocol violation from an agent.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Sandbox provider failure.
    #[error("sandbox error: {0}")]
    Sandbox(String),
    /// Egress was blocked by policy.
    #[error("egress blocked: {0}")]
    EgressBlocked(String),
    /// Unsupported capability / provider.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Invalid caller input.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Missing / invalid credentials.
    #[error("unauthorized")]
    Unauthorized,
    /// Task cancelled.
    #[error("cancelled")]
    Cancelled,
    /// Task timed out.
    #[error("timed out after {0} ms")]
    Timeout(u64),
    /// Underlying I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization failure.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

impl SwarmError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            SwarmError::SessionNotFound(_) => "SESSION_NOT_FOUND",
            SwarmError::StaleFence { .. } => "STALE_FENCE",
            SwarmError::SessionBusy(_) => "SESSION_BUSY",
            SwarmError::NoCapacity(_) => "NO_CAPACITY",
            SwarmError::QueueFull { .. } => "QUEUE_FULL",
            SwarmError::QuotaExhausted { .. } => "RESOURCE_EXHAUSTED",
            SwarmError::BudgetExceeded { .. } => "BUDGET_EXCEEDED",
            SwarmError::TierPolicyViolation { .. } => "TIER_POLICY_VIOLATION",
            SwarmError::Harness(_) => "HARNESS_ERROR",
            SwarmError::Protocol(_) => "PROTOCOL_ERROR",
            SwarmError::Sandbox(_) => "SANDBOX_ERROR",
            SwarmError::EgressBlocked(_) => "EGRESS_BLOCKED",
            SwarmError::Unsupported(_) => "UNSUPPORTED",
            SwarmError::InvalidRequest(_) => "INVALID_REQUEST",
            SwarmError::Unauthorized => "UNAUTHORIZED",
            SwarmError::Cancelled => "CANCELLED",
            SwarmError::Timeout(_) => "TIMEOUT",
            SwarmError::Io(_) => "IO_ERROR",
            SwarmError::Serde(_) => "SERDE_ERROR",
        }
    }

    /// Suggested HTTP status code.
    pub fn http_status(&self) -> u16 {
        match self {
            SwarmError::SessionNotFound(_) => 404,
            SwarmError::StaleFence { .. } | SwarmError::SessionBusy(_) => 409,
            SwarmError::NoCapacity(_) => 503,
            SwarmError::QueueFull { .. } | SwarmError::QuotaExhausted { .. } => 429,
            SwarmError::BudgetExceeded { .. } => 402,
            SwarmError::TierPolicyViolation { .. } | SwarmError::EgressBlocked(_) => 403,
            SwarmError::InvalidRequest(_) | SwarmError::Serde(_) => 400,
            SwarmError::Unsupported(_) => 501,
            SwarmError::Unauthorized => 401,
            SwarmError::Cancelled => 499,
            SwarmError::Timeout(_) => 504,
            SwarmError::Harness(_) | SwarmError::Protocol(_) | SwarmError::Sandbox(_) | SwarmError::Io(_) => 502,
        }
    }

    /// Whether retrying (possibly on another slot / harness) may succeed.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            SwarmError::QuotaExhausted { .. }
                | SwarmError::NoCapacity(_)
                | SwarmError::QueueFull { .. }
                | SwarmError::SessionBusy(_)
                | SwarmError::Harness(_)
                | SwarmError::Timeout(_)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_statuses() {
        let e = SwarmError::QuotaExhausted { retry_after_ms: Some(5) };
        assert_eq!(e.code(), "RESOURCE_EXHAUSTED");
        assert_eq!(e.http_status(), 429);
        assert!(e.is_retryable());
        assert!(e.to_string().contains("retry after 5 ms"));
        assert_eq!(SwarmError::SessionNotFound("x".into()).http_status(), 404);
        assert!(!SwarmError::Unauthorized.is_retryable());
    }
}
