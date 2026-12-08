//! Caller-controlled session policies.

use crate::ids::{FenceToken, SessionId};
use crate::sandbox::{SandboxTier, WorkspaceIsolation};
use serde::{Deserialize, Serialize};

/// What to do when a `ReuseSession` target no longer exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnMissing {
    /// Fail the task with `SESSION_NOT_FOUND`.
    #[default]
    Fail,
    /// Import the last exported capsule into a fresh session (seamless recovery).
    ImportCapsuleToFresh,
    /// Silently start a brand-new empty session.
    StartFresh,
}

/// The caller's explicit choice of session continuity and isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SessionPolicy {
    /// Route to the exact same live agent process/session, preserving context.
    ReuseSession {
        /// Target session.
        session_id: SessionId,
        /// Optional ownership fence; a stale fence is rejected.
        #[serde(default)]
        expected_fence: Option<FenceToken>,
        /// Recovery behaviour when the session is gone.
        #[serde(default)]
        on_missing: OnMissing,
    },
    /// Start a new agent session with zero context bleed.
    FreshSession {
        /// Reuse a warm sandbox slot (after a deterministic `HOME`/`TMPDIR` wipe).
        #[serde(default = "default_true")]
        reuse_warm_sandbox: bool,
        /// Workspace provisioning mode.
        #[serde(default)]
        workspace_mode: WorkspaceIsolation,
    },
    /// Create a dedicated cold sandbox for this task.
    FreshSandbox {
        /// Minimum isolation tier.
        #[serde(default)]
        min_tier: SandboxTier,
        /// Destroy the sandbox as soon as the task finishes.
        #[serde(default = "default_true")]
        teardown_on_complete: bool,
    },
}

fn default_true() -> bool {
    true
}

impl Default for SessionPolicy {
    fn default() -> Self {
        SessionPolicy::FreshSession { reuse_warm_sandbox: true, workspace_mode: WorkspaceIsolation::CleanScratch }
    }
}

impl SessionPolicy {
    /// Reuse `session_id`, failing if missing.
    pub fn reuse(session_id: impl Into<SessionId>) -> Self {
        SessionPolicy::ReuseSession { session_id: session_id.into(), expected_fence: None, on_missing: OnMissing::Fail }
    }

    /// Fresh session in a reset warm slot.
    pub fn fresh_session() -> Self {
        SessionPolicy::default()
    }

    /// Dedicated cold sandbox with guaranteed teardown.
    pub fn fresh_sandbox(min_tier: SandboxTier) -> Self {
        SessionPolicy::FreshSandbox { min_tier, teardown_on_complete: true }
    }

    /// Short wire label (`reuse_session`, `fresh_session`, `fresh_sandbox`).
    pub fn label(&self) -> &'static str {
        match self {
            SessionPolicy::ReuseSession { .. } => "reuse_session",
            SessionPolicy::FreshSession { .. } => "fresh_session",
            SessionPolicy::FreshSandbox { .. } => "fresh_sandbox",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_json_shapes() {
        let p: SessionPolicy = serde_json::from_str(
            r#"{"mode":"reuse_session","session_id":"s1","on_missing":"import_capsule_to_fresh"}"#,
        )
        .unwrap();
        assert_eq!(
            p,
            SessionPolicy::ReuseSession {
                session_id: "s1".into(),
                expected_fence: None,
                on_missing: OnMissing::ImportCapsuleToFresh
            }
        );
        let f: SessionPolicy = serde_json::from_str(r#"{"mode":"fresh_session"}"#).unwrap();
        assert_eq!(f, SessionPolicy::default());
        let s: SessionPolicy = serde_json::from_str(r#"{"mode":"fresh_sandbox","min_tier":"container"}"#).unwrap();
        assert_eq!(s, SessionPolicy::fresh_sandbox(SandboxTier::Container));
        assert_eq!(s.label(), "fresh_sandbox");
    }
}
