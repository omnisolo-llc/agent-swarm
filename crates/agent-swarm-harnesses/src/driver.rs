//! Harness driver and live session traits.

use crate::redact::{RedactedMcpList, extend_redactor};
use agent_swarm_core::{
    FenceToken, HarnessCapabilities, HarnessKind, IdentityWrapper, LossReport, ProcessWrapper, RedactedMap, Result,
    SessionCapsule, SessionId, SwarmEventKind, Usage,
};
use agent_swarm_sandbox::LeakRedactor;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Default byte budget for capsule prompt envelopes.
pub const DEFAULT_ENVELOPE_BYTES: usize = 64 * 1024;

/// One selectable answer to a permission request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionOption {
    /// Option id echoed back to the agent (e.g. `allow-once`).
    pub option_id: String,
    /// Option kind (`allow_once`, `allow_always`, `reject_once`, `reject_always`).
    pub kind: String,
    /// Human-readable label.
    pub name: String,
}

/// A tool permission request raised by an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    /// Session raising the request.
    pub session_id: SessionId,
    /// Tool / action title.
    pub tool: String,
    /// Raw tool call payload.
    pub raw: serde_json::Value,
    /// Options offered by the agent.
    pub options: Vec<PermissionOption>,
}

/// Governance hook answering agent permission requests.
pub trait PermissionHook: Send + Sync + std::fmt::Debug {
    /// Return the chosen `option_id`, or `None` to cancel the request.
    fn decide(&self, request: &PermissionRequest) -> Option<String>;
}

/// Default governance: grant each request exactly once (`allow_once`), never
/// `allow_always`; falls back to rejecting when no once-option exists.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowOncePolicy;

impl PermissionHook for AllowOncePolicy {
    fn decide(&self, request: &PermissionRequest) -> Option<String> {
        request
            .options
            .iter()
            .find(|o| o.kind == "allow_once")
            .or_else(|| request.options.iter().find(|o| o.kind == "reject_once"))
            .map(|o| o.option_id.clone())
    }
}

/// Everything a driver needs to launch a session inside a sandbox.
#[derive(Clone)]
pub struct SessionContext {
    /// Logical session id assigned by the orchestrator.
    pub session_id: SessionId,
    /// Working directory as seen by the agent.
    pub workdir: PathBuf,
    /// Agent environment (merged on top of the sandbox baseline by the wrapper).
    pub env: BTreeMap<String, String>,
    /// Optional model override.
    pub model: Option<String>,
    /// Sandbox-aware process wrapper (adds `bwrap` / `docker exec` / env baseline).
    pub wrapper: Arc<dyn ProcessWrapper>,
    /// Governance hook for permission requests.
    pub permission_hook: Arc<dyn PermissionHook>,
    /// MCP server descriptors forwarded to agents that accept them.
    pub mcp_servers: Vec<serde_json::Value>,
    /// Outbound leak redactor seeded by the orchestrator (plus harness-local secrets).
    pub redactor: Option<LeakRedactor>,
}

impl fmt::Debug for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("session_id", &self.session_id)
            .field("workdir", &self.workdir)
            .field("env", &RedactedMap(&self.env))
            .field("model", &self.model)
            .field("wrapper", &self.wrapper)
            .field("permission_hook", &self.permission_hook)
            .field("mcp_servers", &RedactedMcpList(&self.mcp_servers))
            .field("has_redactor", &self.redactor.is_some())
            .finish()
    }
}

impl SessionContext {
    /// Minimal context with identity wrapping and `allow_once` governance.
    pub fn new(session_id: SessionId, workdir: impl Into<PathBuf>) -> Self {
        Self {
            session_id,
            workdir: workdir.into(),
            env: BTreeMap::new(),
            model: None,
            wrapper: Arc::new(IdentityWrapper),
            permission_hook: Arc::new(AllowOncePolicy),
            mcp_servers: Vec::new(),
            redactor: None,
        }
    }

    /// Set the wrapper.
    #[must_use]
    pub fn with_wrapper(mut self, wrapper: Arc<dyn ProcessWrapper>) -> Self {
        self.wrapper = wrapper;
        self
    }

    /// Add one environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Attach a base leak redactor (e.g. seeded with all auth-pool credentials).
    #[must_use]
    pub fn with_redactor(mut self, redactor: LeakRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Build the effective leak redactor covering any attached base redactor,
    /// `extra_env`, `self.env`, `self.mcp_servers`, and default token patterns.
    pub fn effective_redactor(&self, extra_env: Option<&BTreeMap<String, String>>) -> LeakRedactor {
        let base = self.redactor.clone().unwrap_or_default();
        extend_redactor(&base, extra_env.into_iter().chain(std::iter::once(&self.env)), &self.mcp_servers)
    }
}

/// Result of one prompt turn.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnOutcome {
    /// Final assistant text for the turn.
    pub text: String,
    /// Stop reason (`end_turn`, `cancelled`, `max_tokens`, ...).
    pub stop_reason: String,
    /// Usage for the turn.
    pub usage: Usage,
}

/// A live agent session (one agent process / protocol session).
#[async_trait]
pub trait LiveSession: Send + Sync {
    /// Logical session id.
    fn session_id(&self) -> &SessionId;
    /// Harness kind.
    fn kind(&self) -> HarnessKind;
    /// Harness-native resume handle (ACP session id, `--resume` id, thread id).
    fn native_handle(&self) -> Option<String>;
    /// Run one prompt turn to completion, streaming events via [`LiveSession::events`].
    ///
    /// If the token returned by [`LiveSession::cancel_token`] fires during the
    /// turn, drivers send a cooperative cancel (e.g. `session/cancel`), then
    /// escalate to `SIGTERM` and finally `SIGKILL` of the process group, and
    /// return [`agent_swarm_core::SwarmError::Cancelled`].
    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome>;
    /// Token governing the current/next turn. Drivers replace it with a fresh
    /// token after a cancelled turn, so callers fetch it right before prompting.
    fn cancel_token(&self) -> CancellationToken;
    /// Request cancellation of the in-flight turn.
    async fn cancel(&self) -> Result<()> {
        self.cancel_token().cancel();
        Ok(())
    }
    /// Subscribe to streaming events emitted by the session.
    fn events(&self) -> broadcast::Receiver<SwarmEventKind>;
    /// Export a portable capsule (native handle + whatever history the driver tracks).
    async fn export_capsule(&self) -> Result<SessionCapsule> {
        let mut capsule = SessionCapsule::new(self.session_id().clone(), self.kind(), FenceToken::ZERO);
        capsule.native_handle = self.native_handle();
        Ok(capsule)
    }
    /// Whether the underlying agent process is still alive.
    fn is_alive(&mut self) -> bool;
    /// Gracefully close the session and reap the process group.
    async fn close(self: Box<Self>) -> Result<()>;
}

/// A session produced by importing a capsule.
pub struct ImportedSession {
    /// The new live session.
    pub session: Box<dyn LiveSession>,
    /// What was preserved / lost.
    pub report: LossReport,
    /// Envelope to prepend to the first prompt (prompt-envelope imports).
    pub preamble: Option<String>,
}

impl std::fmt::Debug for ImportedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedSession")
            .field("session_id", self.session.session_id())
            .field("report", &self.report)
            .field("preamble_bytes", &self.preamble.as_ref().map(String::len))
            .finish()
    }
}

/// A driver able to start, resume and import sessions for one harness kind.
#[async_trait]
pub trait AgentHarnessDriver: Send + Sync {
    /// Harness kind served by this driver.
    fn kind(&self) -> HarnessKind;
    /// Static capabilities.
    fn capabilities(&self) -> HarnessCapabilities;
    /// Launch a brand-new session.
    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>>;
    /// Resume a native session by handle.
    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>>;
    /// Import a capsule: native resume when lossless, otherwise a prompt envelope.
    async fn import_capsule(&self, ctx: SessionContext, capsule: &SessionCapsule) -> Result<ImportedSession> {
        let caps = self.capabilities();
        let (report, envelope) = capsule.plan_import(&self.kind(), caps.native_resume, DEFAULT_ENVELOPE_BYTES);
        match (&report.mode, &capsule.native_handle) {
            (agent_swarm_core::ImportMode::NativeResume, Some(handle)) => {
                let session = self.resume_session(ctx, handle).await?;
                Ok(ImportedSession { session, report, preamble: None })
            }
            _ => {
                let session = self.start_session(ctx).await?;
                Ok(ImportedSession { session, report, preamble: envelope })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_once_prefers_once_options() {
        let req = PermissionRequest {
            session_id: "s".into(),
            tool: "shell".into(),
            raw: serde_json::Value::Null,
            options: vec![
                PermissionOption { option_id: "a".into(), kind: "allow_always".into(), name: "Always".into() },
                PermissionOption { option_id: "o".into(), kind: "allow_once".into(), name: "Once".into() },
                PermissionOption { option_id: "r".into(), kind: "reject_once".into(), name: "No".into() },
            ],
        };
        assert_eq!(AllowOncePolicy.decide(&req).as_deref(), Some("o"));
        let only_always = PermissionRequest { options: req.options[..1].to_vec(), ..req };
        assert_eq!(AllowOncePolicy.decide(&only_always), None);
    }
}
