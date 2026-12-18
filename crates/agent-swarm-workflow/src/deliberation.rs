//! Multi-agent plan deliberation state machine:
//! `Propose -> Critique -> Revise -> Approved -> Execute -> Completed`
//! (plus `Rejected` / `TimedOut`). Every phase transition is published on `mesh:deliberation`.

use std::collections::HashSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::dag::TaskDag;
use crate::error::{Result, WorkflowError};
use crate::mesh::{MeshEvent, TOPIC_DELIBERATION, TeammateMesh};
use crate::store::TaskQueueStore;

/// Phase of a deliberation session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliberationPhase {
    /// Waiting for the initial proposal.
    Propose,
    /// Critics review the current plan revision.
    Critique,
    /// The proposer must revise after a change request.
    Revise,
    /// Enough critics approved.
    Approved,
    /// The plan was materialized into the task queue.
    Execute,
    /// All queued work finished successfully.
    Completed,
    /// One or more queued tasks failed permanently during execution.
    Failed,
    /// Rejected by a critic or after exhausting revision rounds.
    Rejected,
    /// The time budget elapsed before execution started.
    TimedOut,
}

impl DeliberationPhase {
    /// Whether no further transition is possible.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Rejected | Self::TimedOut)
    }

    fn can_transition_to(self, to: Self) -> bool {
        use DeliberationPhase::*;
        matches!(
            (self, to),
            (Propose, Critique | Rejected | TimedOut)
                | (Critique, Revise | Approved | Rejected | TimedOut)
                | (Revise, Critique | Rejected | TimedOut)
                | (Approved, Execute | TimedOut)
                | (Execute, Completed | Failed)
        )
    }
}

/// Policy knobs for a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliberationConfig {
    /// Maximum number of change requests honoured before the plan is rejected.
    pub max_revision_rounds: u32,
    /// Distinct approvals (of the current revision) required to approve.
    pub min_approvals: usize,
    /// Require every critic's model family to differ from the proposer's.
    pub require_cross_family_critic: bool,
    /// Optional budget (ms since session start) for reaching `Execute`.
    pub timeout_ms: Option<i64>,
}

impl Default for DeliberationConfig {
    fn default() -> Self {
        Self { max_revision_rounds: 3, min_approvals: 1, require_cross_family_critic: false, timeout_ms: None }
    }
}

/// A critic's verdict on the current revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CritiqueVerdict {
    /// Plan is acceptable.
    Approve,
    /// Plan needs another revision.
    RequestChanges,
    /// Plan is unacceptable.
    Reject,
}

/// What a recorded turn did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnKind {
    /// Initial proposal.
    Proposal,
    /// Critique with a verdict.
    Critique(CritiqueVerdict),
    /// Revised proposal.
    Revision,
    /// Plan materialized into the queue.
    Execution,
    /// Session completed.
    Completion,
}

/// Structured history entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeliberationTurn {
    /// Zero-based position in the history.
    pub turn_index: usize,
    /// Phase the session was in when the turn was taken.
    pub phase: DeliberationPhase,
    /// Acting agent.
    pub agent_id: String,
    /// Model family of the acting agent, if known.
    pub model_family: Option<String>,
    /// What the turn did.
    pub kind: TurnKind,
    /// Free-form rationale / comments.
    pub content: String,
    /// Turn time (epoch ms).
    pub timestamp_ms: i64,
}

/// A single deliberation session over one evolving [`TaskDag`].
pub struct Deliberation {
    session_id: String,
    config: DeliberationConfig,
    mesh: Arc<dyn TeammateMesh>,
    phase: DeliberationPhase,
    started_at_ms: i64,
    plan: Option<TaskDag>,
    proposer: Option<(String, Option<String>)>,
    approvals: HashSet<String>,
    revisions_requested: u32,
    history: Vec<DeliberationTurn>,
}

impl Deliberation {
    /// Opens a session in the `Propose` phase.
    pub fn new(
        session_id: impl Into<String>,
        config: DeliberationConfig,
        mesh: Arc<dyn TeammateMesh>,
        now_ms: i64,
    ) -> Result<Self> {
        if config.min_approvals == 0 {
            return Err(WorkflowError::InvalidArgument("min_approvals must be at least 1".into()));
        }
        Ok(Self {
            session_id: session_id.into(),
            config,
            mesh,
            phase: DeliberationPhase::Propose,
            started_at_ms: now_ms,
            plan: None,
            proposer: None,
            approvals: HashSet::new(),
            revisions_requested: 0,
            history: Vec::new(),
        })
    }

    /// Current phase.
    pub fn phase(&self) -> DeliberationPhase {
        self.phase
    }

    /// Current plan revision, once proposed.
    pub fn plan(&self) -> Option<&TaskDag> {
        self.plan.as_ref()
    }

    /// Structured turn history.
    pub fn history(&self) -> &[DeliberationTurn] {
        &self.history
    }

    /// Number of distinct approvals recorded for the current revision.
    pub fn approval_count(&self) -> usize {
        self.approvals.len()
    }

    fn normalize_family(family: Option<&str>) -> Option<String> {
        family.map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase)
    }

    fn transition(&mut self, to: DeliberationPhase, actor: &str, reason: &str, now_ms: i64) -> Result<()> {
        let from = self.phase;
        if !from.can_transition_to(to) {
            return Err(WorkflowError::InvalidPhase { action: "transition", phase: format!("{from:?}") });
        }
        self.mesh.publish(MeshEvent::new(
            TOPIC_DELIBERATION,
            actor,
            "phase_transition",
            json!({
                "session_id": self.session_id, "from": from, "to": to, "reason": reason,
                "turn_count": self.history.len(),
            }),
            now_ms,
        ))?;
        self.phase = to;
        Ok(())
    }

    /// Enforces the time budget and the expected phase before any action.
    fn guard(&mut self, action: &'static str, allowed: &[DeliberationPhase], now_ms: i64) -> Result<()> {
        let expired = self.config.timeout_ms.is_some_and(|t| now_ms.saturating_sub(self.started_at_ms) >= t);
        if expired && !self.phase.is_terminal() && self.phase != DeliberationPhase::Execute {
            self.transition(DeliberationPhase::TimedOut, "system", "time budget exceeded", now_ms)?;
            return Err(WorkflowError::TimedOut);
        }
        if !allowed.contains(&self.phase) {
            return Err(WorkflowError::InvalidPhase { action, phase: format!("{:?}", self.phase) });
        }
        Ok(())
    }

    /// Applies the timeout policy without any other action; true if the session timed out now.
    pub fn check_timeout(&mut self, now_ms: i64) -> Result<bool> {
        match self.guard("check_timeout", &[], now_ms) {
            Err(WorkflowError::TimedOut) => Ok(true),
            Err(WorkflowError::InvalidPhase { .. }) => Ok(false),
            other => other.map(|_| false),
        }
    }

    fn record(&mut self, agent_id: &str, family: Option<&str>, kind: TurnKind, content: &str, now_ms: i64) {
        self.history.push(DeliberationTurn {
            turn_index: self.history.len(),
            phase: self.phase,
            agent_id: agent_id.to_owned(),
            model_family: family.map(str::to_owned),
            kind,
            content: content.to_owned(),
            timestamp_ms: now_ms,
        });
    }

    /// `Propose -> Critique`: submits the initial plan (validated fail-closed).
    pub fn propose(
        &mut self,
        agent_id: &str,
        model_family: Option<&str>,
        plan: TaskDag,
        rationale: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.guard("propose", &[DeliberationPhase::Propose], now_ms)?;
        plan.validate()?;
        let normalized_family = Self::normalize_family(model_family);
        if self.config.require_cross_family_critic && normalized_family.is_none() {
            return Err(WorkflowError::PolicyViolation(
                "proposer model family is required when cross-family critics are enforced".into(),
            ));
        }
        self.record(agent_id, normalized_family.as_deref(), TurnKind::Proposal, rationale, now_ms);
        if let Err(err) = self.transition(DeliberationPhase::Critique, agent_id, "plan proposed", now_ms) {
            self.history.pop();
            return Err(err);
        }
        self.proposer = Some((agent_id.to_owned(), normalized_family));
        self.plan = Some(plan);
        Ok(())
    }

    /// Records a critique; may move to `Approved`, `Revise` or `Rejected`.
    pub fn critique(
        &mut self,
        agent_id: &str,
        model_family: Option<&str>,
        verdict: CritiqueVerdict,
        comments: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.guard("critique", &[DeliberationPhase::Critique], now_ms)?;
        let (proposer_id, proposer_family) = self.proposer.clone().unwrap_or_default();
        if agent_id == proposer_id {
            return Err(WorkflowError::PolicyViolation("the proposer cannot critique its own plan".into()));
        }
        let normalized_family = Self::normalize_family(model_family);
        if self.config.require_cross_family_critic
            && (normalized_family.is_none() || normalized_family == proposer_family)
        {
            return Err(WorkflowError::PolicyViolation(format!(
                "critic {agent_id} must come from a different model family than the proposer"
            )));
        }
        if verdict == CritiqueVerdict::Approve && self.approvals.contains(agent_id) {
            return Err(WorkflowError::PolicyViolation(format!("critic {agent_id} already approved this revision")));
        }
        self.record(agent_id, normalized_family.as_deref(), TurnKind::Critique(verdict), comments, now_ms);
        match verdict {
            CritiqueVerdict::Approve => {
                if self.approvals.len() + 1 >= self.config.min_approvals {
                    if let Err(err) =
                        self.transition(DeliberationPhase::Approved, agent_id, "approval quorum reached", now_ms)
                    {
                        self.history.pop();
                        return Err(err);
                    }
                }
                self.approvals.insert(agent_id.to_owned());
                Ok(())
            }
            CritiqueVerdict::Reject => {
                if let Err(err) =
                    self.transition(DeliberationPhase::Rejected, agent_id, "critic rejected the plan", now_ms)
                {
                    self.history.pop();
                    return Err(err);
                }
                Ok(())
            }
            CritiqueVerdict::RequestChanges => {
                let next_revisions = self.revisions_requested + 1;
                if next_revisions > self.config.max_revision_rounds {
                    if let Err(err) =
                        self.transition(DeliberationPhase::Rejected, agent_id, "max revision rounds exhausted", now_ms)
                    {
                        self.history.pop();
                        return Err(err);
                    }
                    self.revisions_requested = next_revisions;
                    return Ok(());
                }
                if let Err(err) = self.transition(DeliberationPhase::Revise, agent_id, "changes requested", now_ms) {
                    self.history.pop();
                    return Err(err);
                }
                self.revisions_requested = next_revisions;
                self.approvals.clear();
                Ok(())
            }
        }
    }

    /// `Revise -> Critique`: only the original proposer may submit a revised plan.
    pub fn revise(&mut self, agent_id: &str, plan: TaskDag, notes: &str, now_ms: i64) -> Result<()> {
        self.guard("revise", &[DeliberationPhase::Revise], now_ms)?;
        let (proposer_id, family) = self.proposer.clone().unwrap_or_default();
        if agent_id != proposer_id {
            return Err(WorkflowError::PolicyViolation("only the original proposer may revise the plan".into()));
        }
        plan.validate()?;
        self.record(agent_id, family.as_deref(), TurnKind::Revision, notes, now_ms);
        if let Err(err) = self.transition(DeliberationPhase::Critique, agent_id, "plan revised", now_ms) {
            self.history.pop();
            return Err(err);
        }
        self.plan = Some(plan);
        Ok(())
    }

    /// `Approved -> Execute`: atomically materializes the approved plan into `store`.
    /// If enqueueing fails the session stays `Approved` and the error is returned.
    pub fn execute(&mut self, store: &dyn TaskQueueStore, now_ms: i64) -> Result<()> {
        self.guard("execute", &[DeliberationPhase::Approved], now_ms)?;
        let plan =
            self.plan.as_ref().ok_or_else(|| WorkflowError::InvalidArgument("approved session has no plan".into()))?;
        store.enqueue_plan(plan, now_ms)?;
        self.record("system", None, TurnKind::Execution, "plan materialized", now_ms);
        if let Err(err) = self.transition(DeliberationPhase::Execute, "system", "plan enqueued", now_ms) {
            self.history.pop();
            return Err(err);
        }
        Ok(())
    }

    /// `Execute -> Completed`, once every task in the queue completed successfully.
    pub fn complete(&mut self, store: &dyn TaskQueueStore, now_ms: i64) -> Result<()> {
        self.guard("complete", &[DeliberationPhase::Execute], now_ms)?;
        let plan_id = self.plan.as_ref().map(|p| p.plan_id().to_owned()).unwrap_or_default();
        let progress = store.plan_progress(&plan_id)?;
        if !progress.is_success() {
            return Err(WorkflowError::InvalidArgument(format!(
                "plan {plan_id} is not fully completed ({}/{} tasks)",
                progress.completed, progress.total
            )));
        }
        self.record("system", None, TurnKind::Completion, "all tasks completed", now_ms);
        if let Err(err) = self.transition(DeliberationPhase::Completed, "system", "plan completed", now_ms) {
            self.history.pop();
            return Err(err);
        }
        Ok(())
    }

    /// `Execute -> Failed`, when the materialized plan has finished without succeeding
    /// (at least one failed/cancelled task and no pending/in-progress tasks).
    pub fn fail(&mut self, store: &dyn TaskQueueStore, reason: &str, now_ms: i64) -> Result<()> {
        self.guard("fail", &[DeliberationPhase::Execute], now_ms)?;
        let plan_id = self.plan.as_ref().map(|p| p.plan_id().to_owned()).unwrap_or_default();
        let progress = store.plan_progress(&plan_id)?;
        if !progress.is_finished() || progress.is_success() {
            return Err(WorkflowError::InvalidArgument(format!(
                "plan {plan_id} has not failed (completed={}/{}, failed={}, cancelled={})",
                progress.completed, progress.total, progress.failed, progress.cancelled
            )));
        }
        let msg = if reason.trim().is_empty() { "plan execution failed" } else { reason.trim() };
        self.record("system", None, TurnKind::Completion, msg, now_ms);
        if let Err(err) = self.transition(DeliberationPhase::Failed, "system", msg, now_ms) {
            self.history.pop();
            return Err(err);
        }
        Ok(())
    }
}
