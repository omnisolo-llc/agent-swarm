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

/// Lock-free issuer of strictly increasing [`FenceToken`]s.
#[derive(Debug, Default)]
pub struct FenceCounter(AtomicU64);

impl FenceCounter {
    /// Create a counter whose first issued token is `start + 1`.
    pub fn starting_at(start: u64) -> Self {
        Self(AtomicU64::new(start))
    }

    /// Issue the next strictly increasing fence token.
    pub fn issue(&self) -> FenceToken {
        FenceToken(self.0.fetch_add(1, Ordering::AcqRel).saturating_add(1))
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
