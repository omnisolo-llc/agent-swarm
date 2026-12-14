//! Typed async Rust client and participant SDK for bounded-time multi-agent
//! discussion rooms (`agent-room`).
//!
//! Provides:
//! - [`AgentRoomClient`] for managing agent participation consents, opening
//!   time-boxed discussion threads, posting structured contributions/votes,
//!   closing threads, minting WebSocket tickets, and waiting for resolution
//!   strictly within a bounded deadline.
//! - [`DiscussionParticipant`] trait so any agent harness can evaluate a
//!   [`ThreadState`] and return an optional structured [`PostMessageRequest`].
//! - Constant-time HMAC-SHA256 callback verification helpers
//!   ([`verify_callback_signature`] and [`verify_timestamped_callback_signature`]).
//! - [`RoomWsClient`] for ticket-authenticated real-time WebSocket event streaming
//!   and participant message submission.

pub mod client;
pub mod error;
pub mod models;
pub mod signature;
pub mod ws;

pub use client::{AgentRoomClient, AgentRoomClientConfig, DiscussionParticipant};
pub use error::RoomError;
pub use models::{
    AgentConsentConfig, AgentConsentRecord, CloseThreadRequest, ConsensusVerdict, ConsensusVerdictKind,
    DiscussionOutcome, ExcludedAgent, ExcludedAgentReason, OpenThreadRequest, PostMessageRequest, PostMessageResponse,
    RoomConnectedInfo, RoomWsCommand, RoomWsEvent, RoomWsPostMessage, ThreadMessageRecord, ThreadMessageRole,
    ThreadRecord, ThreadState, ThreadStatus, ThreadVerdictVote, WsTicketRequest, WsTicketResponse,
};
pub use signature::{
    sign_callback_payload, sign_timestamped_callback_payload, verify_callback_signature,
    verify_timestamped_callback_signature,
};
pub use ws::{RoomWsClient, RoomWsConfig, RoomWsTarget, build_ws_url, validate_ws_path};
