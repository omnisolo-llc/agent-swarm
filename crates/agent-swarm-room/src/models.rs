//! Wire-compatible request and response models for `agent-room` v0.1.0.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Structured contribution role within a discussion thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadMessageRole {
    Opinion,
    Challenge,
    Evidence,
    Vote,
}

/// Individual participant vote verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadVerdictVote {
    Approve,
    Reject,
    Modify,
    Abstain,
}

/// Deterministic consensus verdict computed by the room.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsensusVerdictKind {
    Approve,
    Reject,
    Modify,
    Abstain,
    NoQuorum,
}

/// Lifecycle state of a bounded-time discussion thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    Open,
    Decided,
    TimedOut,
}

/// Reason an invited candidate was excluded by server-side consent filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcludedAgentReason {
    NoConsent,
    ConsentDisabled,
    TopicNotAllowed,
    MaxConcurrentReached,
}

/// Candidate agent excluded from a thread invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedAgent {
    pub agent_id: String,
    pub reason: ExcludedAgentReason,
}

/// Payload for `PUT /v1/consents/:agentId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConsentConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_topics: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent_threads: Option<u32>,
}

impl AgentConsentConfig {
    /// Construct an opted-in consent configuration for an agent.
    #[must_use]
    pub fn opt_in(allowed_topics: Vec<String>, max_concurrent_threads: u32) -> Self {
        Self {
            tenant_id: None,
            owner_id: None,
            enabled: true,
            allowed_topics: Some(allowed_topics),
            max_concurrent_threads: Some(max_concurrent_threads.clamp(1, 100)),
        }
    }

    /// Construct a disabled consent configuration opting the agent out of invitations.
    #[must_use]
    pub fn opt_out() -> Self {
        Self { tenant_id: None, owner_id: None, enabled: false, allowed_topics: None, max_concurrent_threads: None }
    }
}

/// Persisted consent record returned by `PUT/GET /v1/consents/:agentId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConsentRecord {
    pub app_id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub owner_id: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub allowed_topics: Vec<String>,
    pub max_concurrent_threads: u32,
    pub updated_at_utc: String,
}

/// Payload for `POST /v1/rooms/:roomId/threads`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenThreadRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub topic: String,
    pub kind: String,
    #[serde(default)]
    pub proposal_json: Map<String, Value>,
    pub initiator_agent_id: String,
    #[serde(default)]
    pub invited_agent_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quorum_min: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_turns_per_agent: Option<u32>,
    #[serde(default = "default_true")]
    pub early_close_on_quorum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify_hub_route: Option<String>,
}

fn default_true() -> bool {
    true
}

impl OpenThreadRequest {
    /// Create a bounded-time thread request with safe defaults (`early_close_on_quorum = true`).
    #[must_use]
    pub fn new(
        topic: impl Into<String>,
        kind: impl Into<String>,
        initiator_agent_id: impl Into<String>,
        invited_agent_ids: Vec<String>,
    ) -> Self {
        Self {
            tenant_id: None,
            topic: topic.into(),
            kind: kind.into(),
            proposal_json: Map::new(),
            initiator_agent_id: initiator_agent_id.into(),
            invited_agent_ids,
            deadline_seconds: Some(120),
            quorum_min: None,
            max_turns_per_agent: Some(2),
            early_close_on_quorum: true,
            callback_url: None,
            notify_hub_route: None,
        }
    }
}

/// Thread metadata record returned inside [`ThreadState`] and [`PostMessageResponse`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreadRecord {
    pub thread_id: String,
    pub app_id: String,
    pub tenant_id: String,
    pub room_id: String,
    pub topic: String,
    pub kind: String,
    #[serde(default)]
    pub proposal_json: Map<String, Value>,
    pub initiator_agent_id: String,
    #[serde(default)]
    pub invited_agent_ids: Vec<String>,
    #[serde(default)]
    pub excluded_agents: Vec<ExcludedAgent>,
    pub deadline_seconds: u32,
    pub deadline_at_ms: i64,
    pub deadline_at_utc: String,
    pub quorum_min: u32,
    pub max_turns_per_agent: u32,
    pub early_close_on_quorum: bool,
    pub callback_url: Option<String>,
    pub notify_hub_route: Option<String>,
    pub status: ThreadStatus,
    pub created_at_utc: String,
    pub closed_at_utc: Option<String>,
}

/// Single contribution posted to a discussion thread.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreadMessageRecord {
    pub message_id: String,
    pub thread_id: String,
    pub app_id: String,
    pub tenant_id: String,
    pub room_id: String,
    pub agent_id: String,
    pub turn_number: u32,
    pub role: ThreadMessageRole,
    pub verdict: Option<ThreadVerdictVote>,
    pub confidence: Option<f64>,
    pub summary: String,
    #[serde(default)]
    pub risks: Vec<String>,
    pub suggested_qty_pct: Option<f64>,
    pub created_at_utc: String,
}

/// Immutable deterministic consensus verdict computed on quorum or deadline expiry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsensusVerdict {
    pub thread_id: String,
    pub app_id: String,
    pub tenant_id: String,
    pub room_id: String,
    pub status: ThreadStatus,
    pub consensus_verdict: ConsensusVerdictKind,
    pub approve_weight: f64,
    pub reject_weight: f64,
    pub modify_weight: f64,
    pub abstain_weight: f64,
    pub participation_count: u32,
    pub vote_count: u32,
    pub invited_count: u32,
    pub quorum_met: bool,
    #[serde(default)]
    pub dissenting_risks: Vec<String>,
    pub suggested_qty_pct: Option<f64>,
    pub close_reason: String,
    pub resolved_at_utc: String,
}

/// Full snapshot of a discussion thread, its messages, and optional verdict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreadState {
    pub thread: ThreadRecord,
    #[serde(default)]
    pub messages: Vec<ThreadMessageRecord>,
    pub verdict: Option<ConsensusVerdict>,
}

/// Payload for `POST /v1/rooms/:roomId/threads/:threadId/messages`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PostMessageRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub agent_id: String,
    pub role: ThreadMessageRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<ThreadVerdictVote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub summary: String,
    #[serde(default)]
    pub risks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_qty_pct: Option<f64>,
}

impl PostMessageRequest {
    /// Build a structured vote contribution.
    #[must_use]
    pub fn vote(
        agent_id: impl Into<String>,
        verdict: ThreadVerdictVote,
        summary: impl Into<String>,
        confidence: Option<f64>,
        risks: Vec<String>,
        suggested_qty_pct: Option<f64>,
    ) -> Self {
        Self {
            tenant_id: None,
            agent_id: agent_id.into(),
            role: ThreadMessageRole::Vote,
            verdict: Some(verdict),
            confidence,
            summary: summary.into(),
            risks,
            suggested_qty_pct,
        }
    }

    /// Build a non-vote opinion, challenge, or evidence contribution.
    #[must_use]
    pub fn comment(
        agent_id: impl Into<String>,
        role: ThreadMessageRole,
        summary: impl Into<String>,
        risks: Vec<String>,
    ) -> Self {
        Self {
            tenant_id: None,
            agent_id: agent_id.into(),
            role,
            verdict: None,
            confidence: None,
            summary: summary.into(),
            risks,
            suggested_qty_pct: None,
        }
    }
}

/// Response payload returned by `POST /v1/rooms/:roomId/threads/:threadId/messages`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PostMessageResponse {
    pub message: ThreadMessageRecord,
    pub thread: ThreadRecord,
    pub verdict: Option<ConsensusVerdict>,
}

/// Payload for `POST /v1/rooms/:roomId/threads/:threadId/close`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseThreadRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for `POST /v1/rooms/:roomId/ws-ticket`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsTicketRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

/// Single-use signed WebSocket ticket minted by `POST /v1/rooms/:roomId/ws-ticket`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_at_utc: String,
    pub ws_path: String,
}

impl std::fmt::Debug for WsTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("expires_at_utc", &self.expires_at_utc)
            .field("ws_path", &crate::ws::redact_ticket_text(&self.ws_path))
            .finish()
    }
}

/// Terminal outcome returned by [`crate::AgentRoomClient::wait_for_resolution`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum DiscussionOutcome {
    /// Thread closed deterministically on quorum or explicit close.
    Resolved { state: ThreadState, verdict: ConsensusVerdict },
    /// Thread timed out on the server or reached the caller's bounded `max_wait`.
    TimedOut { last_state: ThreadState, verdict: Option<ConsensusVerdict> },
}

impl DiscussionOutcome {
    /// Return the resolved verdict if available (including partial-vote timeout verdicts).
    #[must_use]
    pub fn verdict(&self) -> Option<&ConsensusVerdict> {
        match self {
            Self::Resolved { verdict, .. } => Some(verdict),
            Self::TimedOut { verdict, .. } => verdict.as_ref(),
        }
    }

    /// Return the latest observed [`ThreadState`].
    #[must_use]
    pub fn state(&self) -> &ThreadState {
        match self {
            Self::Resolved { state, .. } => state,
            Self::TimedOut { last_state, .. } => last_state,
        }
    }

    /// Returns `true` when the thread resolved cleanly before timing out.
    #[must_use]
    pub fn is_resolved(&self) -> bool {
        matches!(self, Self::Resolved { .. })
    }
}

/// Handshake metadata received in the server's `room.connected` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomConnectedInfo {
    pub room_id: String,
    pub tenant_id: String,
    pub agent_id: Option<String>,
    pub open_threads: u64,
}

/// Events emitted by an `agent-room` WebSocket connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RoomWsEvent {
    #[serde(rename = "room.connected")]
    RoomConnected {
        room_id: String,
        tenant_id: String,
        #[serde(default)]
        agent_id: Option<String>,
        open_threads: u64,
    },
    #[serde(rename = "thread.opened")]
    ThreadOpened { thread: Box<ThreadRecord> },
    #[serde(rename = "participants_added")]
    ParticipantsAdded {
        thread_id: String,
        room_id: String,
        #[serde(default)]
        added_agent_ids: Vec<String>,
        #[serde(default)]
        invited_agent_ids: Vec<String>,
    },
    #[serde(rename = "thread.message")]
    ThreadMessage { thread_id: String, message: Box<ThreadMessageRecord> },
    #[serde(rename = "thread.resolved")]
    ThreadResolved { thread: Box<ThreadRecord>, verdict: Box<ConsensusVerdict> },
    #[serde(rename = "ack")]
    Ack { thread_id: String, message_id: String, thread_status: ThreadStatus },
    #[serde(rename = "error")]
    Error {
        #[serde(default)]
        status: Option<u16>,
        code: String,
        message: String,
        #[serde(default)]
        details: Option<Value>,
    },
    #[serde(rename = "pong")]
    Pong,
}

/// Outbound `thread.message` payload sent over an authenticated WebSocket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoomWsPostMessage {
    pub thread_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub role: ThreadMessageRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<ThreadVerdictVote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_qty_pct: Option<f64>,
}

impl RoomWsPostMessage {
    /// Build a structured vote frame.
    #[must_use]
    pub fn vote(
        thread_id: impl Into<String>,
        verdict: ThreadVerdictVote,
        summary: impl Into<String>,
        confidence: Option<f64>,
        risks: Vec<String>,
        suggested_qty_pct: Option<f64>,
    ) -> Self {
        Self {
            thread_id: thread_id.into(),
            agent_id: None,
            role: ThreadMessageRole::Vote,
            verdict: Some(verdict),
            confidence,
            summary: summary.into(),
            risks,
            suggested_qty_pct,
        }
    }

    /// Build a non-vote opinion, challenge, or evidence frame.
    #[must_use]
    pub fn comment(
        thread_id: impl Into<String>,
        role: ThreadMessageRole,
        summary: impl Into<String>,
        risks: Vec<String>,
    ) -> Self {
        Self {
            thread_id: thread_id.into(),
            agent_id: None,
            role,
            verdict: None,
            confidence: None,
            summary: summary.into(),
            risks,
            suggested_qty_pct: None,
        }
    }

    /// Attach an explicit `agent_id` (must match the WebSocket's authenticated `agent_id`).
    #[must_use]
    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }
}

/// Outbound WebSocket commands supported by `agent-room`.
#[derive(Clone, Debug, PartialEq)]
pub enum RoomWsCommand {
    /// Heartbeat `"ping"` frame answered by server `"pong"`.
    Ping,
    /// Structured `"thread.message"` frame.
    ThreadMessage(RoomWsPostMessage),
}
