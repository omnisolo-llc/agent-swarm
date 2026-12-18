//! Strongly typed identifiers and monotonic fence tokens.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// Construct from any string-like value.
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Generate a fresh random identifier (`<prefix>_<uuid-v4-simple>`).
            pub fn random() -> Self {
                Self(format!("{}_{}", $prefix, uuid::Uuid::new_v4().simple()))
            }

            /// Borrow the identifier as `&str`.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }
    };
}

string_id!(
    /// Identifier of one logical agent session (stable across turns).
    SessionId,
    "ses"
);
string_id!(
    /// Identifier of one submitted task.
    TaskId,
    "tsk"
);
string_id!(
    /// Identifier of one warm-pool / sandbox slot.
    SlotId,
    "slot"
);

/// Monotonic fencing token guarding session ownership.
///
/// Every time a session changes owner (new worker, capsule import, restart),
/// the fence is advanced. A caller that presents a stale fence is rejected
/// with [`crate::SwarmError::StaleFence`], preventing split-brain writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub struct FenceToken(pub u64);

impl FenceToken {
    /// The zero fence (never issued by a [`FenceCounter`]).
    pub const ZERO: FenceToken = FenceToken(0);

    /// Return the next fence value.
    #[must_use]
    pub fn next(self) -> FenceToken {
        FenceToken(self.0.saturating_add(1))
    }

    /// `true` when `self` is older than `current`.
    pub fn is_stale_against(self, current: FenceToken) -> bool {
        self < current
    }
}

impl fmt::Display for FenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fence:{}", self.0)
    }
}

/// Maximum byte length for validated task, session, and tenant identifiers.
pub const MAX_SAFE_ID_LEN: usize = 64;

/// Validate a task or session identifier (`1..=64` ASCII bytes, starting with an
/// ASCII alphanumeric character, containing only `[A-Za-z0-9_-]`).
pub fn validate_identifier(kind: &str, value: &str) -> crate::Result<()> {
    let ok = !value.is_empty()
        && value.len() <= MAX_SAFE_ID_LEN
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(()) } else { Err(crate::SwarmError::InvalidRequest(format!("invalid {kind} `{value}`"))) }
}

/// Validate a tenant identifier (`1..=64` ASCII bytes, starting with an ASCII
/// alphanumeric character, containing only `[A-Za-z0-9._-]`, no `..`).
pub fn validate_tenant_id(value: &str) -> crate::Result<()> {
    let ok = !value.is_empty()
        && value.len() <= MAX_SAFE_ID_LEN
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && !value.contains("..")
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok { Ok(()) } else { Err(crate::SwarmError::InvalidRequest(format!("invalid tenant_id `{value}`"))) }
}

/// Normalize an optional tenant identifier identically across queue, pool, and
/// ledger (`None` or blank-only -> `None`; otherwise trimmed).
#[must_use]
pub fn normalize_tenant_id(value: Option<&str>) -> Option<String> {
    value.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// Lock-free issuer of strictly increasing [`FenceToken`]s (saturating at `u64::MAX`).
#[derive(Debug, Default)]
pub struct FenceCounter(AtomicU64);

impl FenceCounter {
    /// Create a counter whose first issued token is `start.saturating_add(1)`.
    pub fn starting_at(start: u64) -> Self {
        Self(AtomicU64::new(start))
    }

    /// Issue the next strictly increasing fence token, saturating at `u64::MAX`.
    pub fn issue(&self) -> FenceToken {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(1);
            match self.0.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return FenceToken(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Most recently issued token (or `ZERO`).
    pub fn current(&self) -> FenceToken {
        FenceToken(self.0.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_counter_is_strictly_monotonic() {
        let c = FenceCounter::default();
        let a = c.issue();
        let b = c.issue();
        assert!(a < b);
        assert!(a.is_stale_against(b));
        assert!(!b.is_stale_against(a));
        assert_eq!(c.current(), b);
        assert_eq!(FenceToken::ZERO.next(), FenceToken(1));
    }

    #[test]
    fn random_ids_are_prefixed_and_unique() {
        let a = SessionId::random();
        let b = SessionId::random();
        assert!(a.as_str().starts_with("ses_"));
        assert_ne!(a, b);
        assert!(TaskId::random().as_str().starts_with("tsk_"));
        assert!(SlotId::random().as_str().starts_with("slot_"));
    }

    #[test]
    fn ids_serialize_transparently() {
        let id = SessionId::new("abc");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"abc\"");
        assert_eq!(serde_json::to_string(&FenceToken(7)).unwrap(), "7");
    }
}
