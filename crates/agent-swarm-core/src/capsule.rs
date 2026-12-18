//! Portable session capsules for cross-worker / cross-harness handoff.

use crate::harness::HarnessKind;
use crate::ids::{FenceToken, SessionId};
use crate::time::now_ms;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current capsule schema version.
pub const CAPSULE_VERSION: u32 = 1;

/// Speaker of a capsule turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnRole {
    /// System / operator instructions.
    System,
    /// Human or orchestrator prompt.
    User,
    /// Agent response.
    Assistant,
    /// Tool call or tool result summary.
    Tool,
}

/// One conversational turn carried by a capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleTurn {
    /// Speaker.
    pub role: TurnRole,
    /// Text content.
    pub content: String,
}

/// A portable, harness-neutral snapshot of an agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCapsule {
    /// Schema version (`CAPSULE_VERSION`).
    pub version: u32,
    /// Session the capsule was exported from.
    pub session_id: SessionId,
    /// Harness that produced the capsule.
    pub source_harness: HarnessKind,
    /// Fence at export time.
    pub fence: FenceToken,
    /// Export timestamp (ms since epoch).
    pub exported_at_ms: u64,
    /// Ordered conversation turns.
    pub turns: Vec<CapsuleTurn>,
    /// Optional rolling summary of older turns.
    pub summary: Option<String>,
    /// Harness-native resume handle (e.g. ACP session id, `--resume` id).
    pub native_handle: Option<String>,
    /// Workspace reference (path / git ref) for the receiving worker.
    pub workspace_ref: Option<String>,
    /// Free-form metadata.
    pub metadata: BTreeMap<String, String>,
}

/// How a capsule is imported into a target harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Same harness, native resume handle used: lossless.
    NativeResume,
    /// History replayed as a structured prompt envelope (portable, lossy on native state).
    PromptEnvelope,
}

/// What was preserved and what was lost during a capsule import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossReport {
    /// Harness that exported the capsule.
    pub source_harness: HarnessKind,
    /// Harness that imported it.
    pub target_harness: HarnessKind,
    /// Mode used.
    pub mode: ImportMode,
    /// Turns carried into the new session.
    pub turns_carried: usize,
    /// Turns dropped (e.g. due to the envelope budget).
    pub turns_dropped: usize,
    /// Whether harness-native state (tool caches, native ids) was dropped.
    pub native_state_dropped: bool,
    /// Human-readable notes.
    pub notes: Vec<String>,
}

impl LossReport {
    /// `true` when nothing was lost.
    pub fn is_lossless(&self) -> bool {
        self.turns_dropped == 0 && !self.native_state_dropped
    }
}

impl SessionCapsule {
    /// Create an empty capsule for `session_id`.
    pub fn new(session_id: SessionId, source_harness: HarnessKind, fence: FenceToken) -> Self {
        Self {
            version: CAPSULE_VERSION,
            session_id,
            source_harness,
            fence,
            exported_at_ms: now_ms(),
            turns: Vec::new(),
            summary: None,
            native_handle: None,
            workspace_ref: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Append a turn.
    pub fn push_turn(&mut self, role: TurnRole, content: impl Into<String>) {
        self.turns.push(CapsuleTurn { role, content: content.into() });
    }

    /// Plan an import into `target`, honouring a byte budget for the envelope.
    ///
    /// Returns the loss report and, for [`ImportMode::PromptEnvelope`], the
    /// envelope text that primes the fresh session. The most recent turns are
    /// kept when the budget is exceeded.
    pub fn plan_import(
        &self,
        target: &HarnessKind,
        target_native_resume: bool,
        max_envelope_bytes: usize,
    ) -> (LossReport, Option<String>) {
        if &self.source_harness == target && target_native_resume && self.native_handle.is_some() {
            return (
                LossReport {
                    source_harness: self.source_harness.clone(),
                    target_harness: target.clone(),
                    mode: ImportMode::NativeResume,
                    turns_carried: self.turns.len(),
                    turns_dropped: 0,
                    native_state_dropped: false,
                    notes: vec!["native resume handle reused".into()],
                },
                None,
            );
        }

        let header =
            "[agent-swarm session capsule]\nYou are continuing an existing session. Prior conversation follows.\n";
        let footer = "[end of capsule] Continue from here.\n";
        let mut budget = max_envelope_bytes.saturating_sub(header.len() + footer.len());
        let mut kept: Vec<String> = Vec::new();
        let mut summary_truncated = false;
        let summary_block = if let Some(s) = self.summary.as_ref() {
            const PREFIX: &str = "<summary>\n";
            const SUFFIX: &str = "\n</summary>\n";
            let overhead = PREFIX.len() + SUFFIX.len();
            if budget <= overhead {
                summary_truncated = !s.is_empty();
                None
            } else {
                let avail = budget - overhead;
                let text = if s.len() <= avail {
                    s.as_str()
                } else {
                    summary_truncated = true;
                    let mut cut = avail;
                    while cut > 0 && !s.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    &s[..cut]
                };
                if text.is_empty() && !s.is_empty() {
                    None
                } else {
                    let block = format!("{PREFIX}{text}{SUFFIX}");
                    budget = budget.saturating_sub(block.len());
                    Some(block)
                }
            }
        } else {
            None
        };
        for turn in self.turns.iter().rev() {
            let role = match turn.role {
                TurnRole::System => "system",
                TurnRole::User => "user",
                TurnRole::Assistant => "assistant",
                TurnRole::Tool => "tool",
            };
            let line = format!("<{role}>\n{}\n</{role}>\n", turn.content);
            if line.len() > budget {
                break;
            }
            budget -= line.len();
            kept.push(line);
        }
        kept.reverse();
        let carried = kept.len();
        let dropped = self.turns.len() - carried;
        let mut envelope = String::with_capacity(max_envelope_bytes.min(1 << 20));
        envelope.push_str(header);
        if let Some(block) = summary_block {
            envelope.push_str(&block);
        }
        for line in kept {
            envelope.push_str(&line);
        }
        envelope.push_str(footer);

        let mut notes = Vec::new();
        if &self.source_harness != target {
            notes.push(format!("cross-harness handoff {} -> {}", self.source_harness, target));
        }
        if summary_truncated {
            notes.push("summary truncated to fit envelope budget".into());
        }
        if dropped > 0 {
            notes.push(format!("{dropped} oldest turn(s) dropped to fit envelope budget"));
        }
        let native_state_dropped = self.native_handle.is_some();
        if native_state_dropped {
            notes.push("harness-native state not transferable; replayed as prompt envelope".into());
        }
        (
            LossReport {
                source_harness: self.source_harness.clone(),
                target_harness: target.clone(),
                mode: ImportMode::PromptEnvelope,
                turns_carried: carried,
                turns_dropped: dropped,
                native_state_dropped,
                notes,
            },
            Some(envelope),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capsule() -> SessionCapsule {
        let mut c = SessionCapsule::new("s".into(), HarnessKind::Codex, FenceToken(3));
        c.push_turn(TurnRole::User, "remember the word kiwi");
        c.push_turn(TurnRole::Assistant, "ok, kiwi");
        c
    }

    #[test]
    fn native_resume_is_lossless() {
        let mut c = capsule();
        c.native_handle = Some("native-1".into());
        let (report, env) = c.plan_import(&HarnessKind::Codex, true, 4096);
        assert_eq!(report.mode, ImportMode::NativeResume);
        assert!(report.is_lossless());
        assert!(env.is_none());
    }

    #[test]
    fn cross_harness_uses_envelope() {
        let c = capsule();
        let (report, env) = c.plan_import(&HarnessKind::OpenCode, true, 4096);
        assert_eq!(report.mode, ImportMode::PromptEnvelope);
        assert_eq!(report.turns_carried, 2);
        assert!(report.is_lossless());
        assert!(env.unwrap().contains("kiwi"));
    }

    #[test]
    fn budget_drops_oldest_turns() {
        let mut c = capsule();
        c.push_turn(TurnRole::User, "x".repeat(200));
        let (report, env) = c.plan_import(&HarnessKind::OpenCode, false, 400);
        assert!(report.turns_dropped >= 1);
        assert!(!report.is_lossless());
        assert!(env.unwrap().contains("xxxx"));
    }
}
