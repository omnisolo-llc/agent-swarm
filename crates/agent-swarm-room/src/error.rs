//! Typed error definitions for [`crate::AgentRoomClient`].

use thiserror::Error;

/// Errors returned by [`crate::AgentRoomClient`] operations.
#[derive(Debug, Error)]
pub enum RoomError {
    /// Client configuration or request argument validation failed before I/O.
    #[error("invalid agent-room configuration: {0}")]
    InvalidConfig(String),

    /// Authentication failed (`HTTP 401`).
    #[error("unauthorized ({code}): {message}")]
    Unauthorized { code: String, message: String },

    /// Caller lacks scope or consent permission (`HTTP 403`).
    #[error("forbidden ({code}): {message}")]
    Forbidden { code: String, message: String },

    /// Resource not found (`HTTP 404`).
    #[error("not found ({code}): {message}")]
    NotFound { code: String, message: String },

    /// Thread is already closed or resolved (`HTTP 409`).
    #[error("thread closed ({code}): {message}")]
    ThreadClosed { code: String, message: String },

    /// Anti-bot-storm turn limit or rate limit exceeded (`HTTP 429`).
    #[error("rate limited ({code}): {message}")]
    RateLimited { code: String, message: String, retry_after_secs: Option<u64> },

    /// Unexpected non-2xx API response.
    #[error("agent-room API error HTTP {status} ({code}): {message}")]
    Api { status: u16, code: String, message: String },

    /// Network, TLS, or timeout failure (redacted of credentials).
    #[error("agent-room HTTP transport error: {0}")]
    Http(String),

    /// Response payload did not match expected schema.
    #[error("agent-room response decode error: {0}")]
    Deserialize(String),
}
