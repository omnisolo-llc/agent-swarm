//! Async HTTP client and participant trait for bounded-time `agent-room` sessions.

use crate::error::RoomError;
use crate::models::{
    AgentConsentConfig, AgentConsentRecord, CloseThreadRequest, DiscussionOutcome, OpenThreadRequest,
    PostMessageRequest, PostMessageResponse, ThreadState, ThreadStatus, ThreadVerdictVote, WsTicketRequest,
    WsTicketResponse,
};
use async_trait::async_trait;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Pure participant interface allowing any agent harness to evaluate a room
/// discussion thread and optionally contribute an opinion, challenge, evidence,
/// or structured vote.
#[async_trait]
pub trait DiscussionParticipant: Send + Sync {
    async fn evaluate_proposal(&self, thread: &ThreadState) -> Option<PostMessageRequest>;
}

/// Configuration for [`AgentRoomClient`].
#[derive(Clone)]
pub struct AgentRoomClientConfig {
    /// Base URL of the `agent-room` service (must be `https://`, or loopback `http://` in tests).
    pub base_url: String,
    /// Per-app API key sent via `X-Agent-Room-Key`. Never printed in `Debug` or errors.
    pub api_key: String,
    /// Optional default tenant scope sent via `X-Tenant-Id`.
    pub tenant_id: Option<String>,
    /// Per-request HTTP timeout (default: 15s).
    pub request_timeout: Duration,
    /// Poll interval used by [`AgentRoomClient::wait_for_resolution`] (default: 500ms).
    pub poll_interval: Duration,
}

impl fmt::Debug for AgentRoomClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRoomClientConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("request_timeout", &self.request_timeout)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

impl AgentRoomClientConfig {
    /// Create a configuration with bounded default request timeout and poll interval.
    #[must_use]
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: api_key.into(),
            tenant_id: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    /// Attach a default `X-Tenant-Id` scope header.
    #[must_use]
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Override per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override polling interval used by [`AgentRoomClient::wait_for_resolution`].
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }
}

#[derive(Deserialize)]
struct ConsentEnvelope {
    consent: AgentConsentRecord,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: Option<String>,
    message: Option<String>,
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(['[', ']']);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_base_url(raw: &str) -> Result<String, RoomError> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(RoomError::InvalidConfig("base_url contains control characters".to_owned()));
    }
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| RoomError::InvalidConfig(format!("invalid base_url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RoomError::InvalidConfig("base_url must not contain embedded credentials".to_owned()));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RoomError::InvalidConfig("base_url must not contain query parameters or fragments".to_owned()));
    }
    if parsed.port() == Some(0) {
        return Err(RoomError::InvalidConfig("base_url port must not be 0".to_owned()));
    }
    let Some(host) = parsed.host_str() else {
        return Err(RoomError::InvalidConfig("base_url must include a host".to_owned()));
    };
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        _ => {
            return Err(RoomError::InvalidConfig(
                "base_url must use https:// (http:// is allowed only for loopback addresses)".to_owned(),
            ));
        }
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_segment(value: &str, label: &str) -> Result<String, RoomError> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(RoomError::InvalidConfig(format!("{label} contains control characters")));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(RoomError::InvalidConfig(format!("{label} must be between 1 and 128 characters")));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(RoomError::InvalidConfig(format!("{label} contains invalid path characters")));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-')) {
        return Err(RoomError::InvalidConfig(format!("{label} contains invalid path characters")));
    }
    Ok(trimmed.to_owned())
}

fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)).unwrap_or(0)
}

/// Async HTTP client for bounded-time `agent-room` discussions.
#[derive(Clone)]
pub struct AgentRoomClient {
    http: Client,
    base_url: String,
    api_key: String,
    tenant_id: Option<String>,
    poll_interval: Duration,
}

impl fmt::Debug for AgentRoomClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRoomClient")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

impl AgentRoomClient {
    /// Construct a new validated [`AgentRoomClient`].
    pub fn new(config: AgentRoomClientConfig) -> Result<Self, RoomError> {
        let base_url = validate_base_url(&config.base_url)?;
        if config.api_key.bytes().any(|b| b.is_ascii_control()) {
            return Err(RoomError::InvalidConfig("api_key contains invalid HTTP header bytes".to_owned()));
        }
        let api_key = config.api_key.trim().to_owned();
        if api_key.is_empty() {
            return Err(RoomError::InvalidConfig("api_key must not be empty".to_owned()));
        }
        if config.tenant_id.as_deref().is_some_and(|t| t.bytes().any(|b| b.is_ascii_control())) {
            return Err(RoomError::InvalidConfig("tenant_id contains invalid HTTP header bytes".to_owned()));
        }
        let tenant_id = config.tenant_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        let timeout = if config.request_timeout.is_zero() { DEFAULT_REQUEST_TIMEOUT } else { config.request_timeout };
        let poll_interval = config.poll_interval.max(MIN_POLL_INTERVAL);

        let http = Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| RoomError::InvalidConfig(format!("failed to build HTTP client: {e}")))?;

        Ok(Self { http, base_url, api_key, tenant_id, poll_interval })
    }

    /// Base URL configured for this client.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn build_headers(&self, tenant_override: Option<&str>) -> Result<HeaderMap, RoomError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let key_val = HeaderValue::from_str(&self.api_key)
            .map_err(|_| RoomError::InvalidConfig("api_key contains invalid HTTP header bytes".to_owned()))?;
        headers.insert("X-Agent-Room-Key", key_val);
        if let Some(raw_tid) = tenant_override {
            if raw_tid.bytes().any(|b| b.is_ascii_control()) {
                return Err(RoomError::InvalidConfig("tenant_id contains invalid HTTP header bytes".to_owned()));
            }
        }
        if let Some(tid) = tenant_override.map(str::trim).filter(|s| !s.is_empty()).or(self.tenant_id.as_deref()) {
            let tid_val = HeaderValue::from_str(tid)
                .map_err(|_| RoomError::InvalidConfig("tenant_id contains invalid HTTP header bytes".to_owned()))?;
            headers.insert("X-Tenant-Id", tid_val);
        }
        Ok(headers)
    }

    async fn send_json<Req, Resp>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Req>,
        tenant_override: Option<&str>,
    ) -> Result<Resp, RoomError>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        let url = format!("{}{}", self.base_url, path);
        let mut headers = self.build_headers(tenant_override)?;
        let mut builder = self.http.request(method, &url);
        if let Some(payload) = body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            builder = builder.json(payload);
        }
        let mut resp =
            builder.headers(headers).send().await.map_err(|e| RoomError::Http(e.without_url().to_string()))?;

        const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
        let status = resp.status();
        let retry_after_secs =
            resp.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<u64>().ok());
        if resp.content_length().is_some_and(|len| len > MAX_HTTP_RESPONSE_BYTES as u64) {
            return Err(RoomError::Http(format!(
                "response body exceeds maximum allowed size ({MAX_HTTP_RESPONSE_BYTES} bytes)"
            )));
        }
        let mut raw_bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| RoomError::Http(e.without_url().to_string()))? {
            if raw_bytes.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                return Err(RoomError::Http(format!(
                    "response body exceeds maximum allowed size ({MAX_HTTP_RESPONSE_BYTES} bytes)"
                )));
            }
            raw_bytes.extend_from_slice(&chunk);
        }

        if status.is_success() {
            return serde_json::from_slice::<Resp>(&raw_bytes)
                .map_err(|e| RoomError::Deserialize(format!("failed to decode JSON response: {e}")));
        }

        let (code, message) = match serde_json::from_slice::<ErrorEnvelope>(&raw_bytes) {
            Ok(env) => {
                let err = env.error;
                (
                    err.as_ref().and_then(|e| e.code.clone()).unwrap_or_else(|| format!("HTTP_{}", status.as_u16())),
                    err.and_then(|e| e.message)
                        .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_owned()),
                )
            }
            Err(_) => (format!("HTTP_{}", status.as_u16()), status.canonical_reason().unwrap_or("error").to_owned()),
        };

        Err(match status {
            StatusCode::UNAUTHORIZED => RoomError::Unauthorized { code, message },
            StatusCode::FORBIDDEN => RoomError::Forbidden { code, message },
            StatusCode::NOT_FOUND => RoomError::NotFound { code, message },
            StatusCode::CONFLICT => RoomError::ThreadClosed { code, message },
            StatusCode::TOO_MANY_REQUESTS => RoomError::RateLimited { code, message, retry_after_secs },
            _ => RoomError::Api { status: status.as_u16(), code, message },
        })
    }

    /// Upsert participation consent for an agent (`PUT /v1/consents/:agentId`).
    pub async fn set_consent(
        &self,
        agent_id: &str,
        config: &AgentConsentConfig,
    ) -> Result<AgentConsentRecord, RoomError> {
        let aid = validate_segment(agent_id, "agent_id")?;
        let env: ConsentEnvelope = self
            .send_json(Method::PUT, &format!("/v1/consents/{aid}"), Some(config), config.tenant_id.as_deref())
            .await?;
        Ok(env.consent)
    }

    /// Fetch participation consent for an agent (`GET /v1/consents/:agentId`).
    pub async fn get_consent(&self, agent_id: &str) -> Result<AgentConsentRecord, RoomError> {
        let aid = validate_segment(agent_id, "agent_id")?;
        let env: ConsentEnvelope =
            self.send_json::<(), _>(Method::GET, &format!("/v1/consents/{aid}"), None, None).await?;
        Ok(env.consent)
    }

    /// Open a bounded-time discussion thread (`POST /v1/rooms/:roomId/threads`).
    pub async fn open_thread(&self, room_id: &str, req: &OpenThreadRequest) -> Result<ThreadState, RoomError> {
        let rid = validate_segment(room_id, "room_id")?;
        self.send_json(Method::POST, &format!("/v1/rooms/{rid}/threads"), Some(req), req.tenant_id.as_deref()).await
    }

    /// Retrieve current thread state, messages, and optional verdict (`GET /v1/rooms/:roomId/threads/:threadId`).
    pub async fn get_thread(&self, room_id: &str, thread_id: &str) -> Result<ThreadState, RoomError> {
        let rid = validate_segment(room_id, "room_id")?;
        let tid = validate_segment(thread_id, "thread_id")?;
        self.send_json::<(), _>(Method::GET, &format!("/v1/rooms/{rid}/threads/{tid}"), None, None).await
    }

    /// Post a structured opinion, challenge, evidence, or vote (`POST /v1/rooms/:roomId/threads/:threadId/messages`).
    pub async fn post_message(
        &self,
        room_id: &str,
        thread_id: &str,
        req: &PostMessageRequest,
    ) -> Result<PostMessageResponse, RoomError> {
        let rid = validate_segment(room_id, "room_id")?;
        let tid = validate_segment(thread_id, "thread_id")?;
        self.send_json(
            Method::POST,
            &format!("/v1/rooms/{rid}/threads/{tid}/messages"),
            Some(req),
            req.tenant_id.as_deref(),
        )
        .await
    }

    /// Convenience helper to submit a structured vote (`role = "vote"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_vote(
        &self,
        room_id: &str,
        thread_id: &str,
        agent_id: &str,
        verdict: ThreadVerdictVote,
        summary: impl Into<String>,
        confidence: Option<f64>,
        risks: Vec<String>,
        suggested_qty_pct: Option<f64>,
    ) -> Result<PostMessageResponse, RoomError> {
        let req = PostMessageRequest::vote(agent_id, verdict, summary, confidence, risks, suggested_qty_pct);
        self.post_message(room_id, thread_id, &req).await
    }

    /// Deterministically close an open thread early (`POST /v1/rooms/:roomId/threads/:threadId/close`).
    pub async fn close_thread(
        &self,
        room_id: &str,
        thread_id: &str,
        reason: Option<&str>,
    ) -> Result<ThreadState, RoomError> {
        let rid = validate_segment(room_id, "room_id")?;
        let tid = validate_segment(thread_id, "thread_id")?;
        let req = CloseThreadRequest { tenant_id: None, reason: reason.map(str::to_owned) };
        self.send_json(Method::POST, &format!("/v1/rooms/{rid}/threads/{tid}/close"), Some(&req), None).await
    }

    /// Mint a single-use signed WebSocket ticket (`POST /v1/rooms/:roomId/ws-ticket`).
    pub async fn mint_ws_ticket(&self, room_id: &str, req: &WsTicketRequest) -> Result<WsTicketResponse, RoomError> {
        let rid = validate_segment(room_id, "room_id")?;
        self.send_json(Method::POST, &format!("/v1/rooms/{rid}/ws-ticket"), Some(req), req.tenant_id.as_deref()).await
    }

    /// Fetch a thread, invoke `participant.evaluate_proposal`, and post the
    /// returned message if the participant chose to respond.
    pub async fn participate_once(
        &self,
        room_id: &str,
        thread_id: &str,
        participant: &dyn DiscussionParticipant,
    ) -> Result<Option<PostMessageResponse>, RoomError> {
        let state = self.get_thread(room_id, thread_id).await?;
        if state.thread.status != ThreadStatus::Open {
            return Ok(None);
        }
        let Some(msg) = participant.evaluate_proposal(&state).await else {
            return Ok(None);
        };
        let resp = self.post_message(room_id, thread_id, &msg).await?;
        Ok(Some(resp))
    }

    /// Poll until the thread resolves or hits the strictly bounded deadline
    /// `min(thread.deadline_at_ms, now + max_wait)`. Never waits indefinitely.
    pub async fn wait_for_resolution(
        &self,
        room_id: &str,
        thread_id: &str,
        max_wait: Duration,
    ) -> Result<DiscussionOutcome, RoomError> {
        let hard_local_deadline = Instant::now()
            .checked_add(max_wait)
            .ok_or_else(|| RoomError::InvalidConfig("max_wait exceeds maximum representable deadline".to_owned()))?;

        loop {
            let state = self.get_thread(room_id, thread_id).await?;
            match state.thread.status {
                ThreadStatus::Decided => {
                    if let Some(verdict) = state.verdict.clone() {
                        return Ok(DiscussionOutcome::Resolved { state, verdict });
                    }
                    return Ok(DiscussionOutcome::TimedOut { verdict: None, last_state: state });
                }
                ThreadStatus::TimedOut => {
                    let verdict = state.verdict.clone();
                    return Ok(DiscussionOutcome::TimedOut { last_state: state, verdict });
                }
                ThreadStatus::Open => {}
            }

            let now_inst = Instant::now();
            if now_inst >= hard_local_deadline {
                let verdict = state.verdict.clone();
                return Ok(DiscussionOutcome::TimedOut { last_state: state, verdict });
            }

            let remaining_local = hard_local_deadline.saturating_duration_since(now_inst);
            let remaining_server = if state.thread.deadline_at_ms > 0 {
                let delta_ms = state.thread.deadline_at_ms.saturating_sub(now_epoch_ms());
                if delta_ms <= 0 {
                    // Server deadline already passed; give a tiny grace poll if local budget allows, else time out.
                    let grace = remaining_local.min(self.poll_interval);
                    if grace.is_zero() {
                        let verdict = state.verdict.clone();
                        return Ok(DiscussionOutcome::TimedOut { last_state: state, verdict });
                    }
                    tokio::time::sleep(grace).await;
                    let final_state = self.get_thread(room_id, thread_id).await?;
                    return match final_state.thread.status {
                        ThreadStatus::Decided => {
                            if let Some(verdict) = final_state.verdict.clone() {
                                Ok(DiscussionOutcome::Resolved { state: final_state, verdict })
                            } else {
                                Ok(DiscussionOutcome::TimedOut { last_state: final_state, verdict: None })
                            }
                        }
                        ThreadStatus::TimedOut | ThreadStatus::Open => {
                            let verdict = final_state.verdict.clone();
                            Ok(DiscussionOutcome::TimedOut { last_state: final_state, verdict })
                        }
                    };
                }
                Duration::from_millis(delta_ms as u64)
            } else {
                remaining_local
            };

            let sleep_for = self.poll_interval.min(remaining_local).min(remaining_server);
            if sleep_for.is_zero() {
                let verdict = state.verdict.clone();
                return Ok(DiscussionOutcome::TimedOut { last_state: state, verdict });
            }
            tokio::time::sleep(sleep_for).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_rejects_non_https_public_urls_and_redacts_api_key() {
        let bad = AgentRoomClient::new(AgentRoomClientConfig::new("http://room.example.com", "ark_secret_12345678"));
        assert!(matches!(bad, Err(RoomError::InvalidConfig(_))));

        let bad_creds = AgentRoomClient::new(AgentRoomClientConfig::new(
            "https://user:pass@room.example.com",
            "ark_secret_12345678",
        ));
        assert!(matches!(bad_creds, Err(RoomError::InvalidConfig(_))));

        let bad_empty = AgentRoomClient::new(AgentRoomClientConfig::new("https://room.example.com", "   "));
        assert!(matches!(bad_empty, Err(RoomError::InvalidConfig(_))));

        let ok = AgentRoomClient::new(AgentRoomClientConfig::new("https://room.example.com", "ark_super_secret_token"))
            .expect("valid https config");
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("ark_super_secret_token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn segment_validation_blocks_path_traversal() {
        assert!(validate_segment("room-alpha_1:prod", "room_id").is_ok());
        assert!(validate_segment(".", "room_id").is_err());
        assert!(validate_segment("..", "room_id").is_err());
        assert!(validate_segment("../etc", "room_id").is_err());
        assert!(validate_segment("a/b", "room_id").is_err());
        assert!(validate_segment("\nroom-1", "room_id").is_err());
        assert!(validate_segment("room-1\0", "room_id").is_err());
        assert!(validate_segment("", "room_id").is_err());

        let bad_key = AgentRoomClient::new(AgentRoomClientConfig::new("https://room.example.com", "ark_1\r\n"));
        assert!(matches!(bad_key, Err(RoomError::InvalidConfig(_))));
        let bad_tid = AgentRoomClient::new(
            AgentRoomClientConfig::new("https://room.example.com", "ark_valid_secret").with_tenant_id("tenant\n"),
        );
        assert!(matches!(bad_tid, Err(RoomError::InvalidConfig(_))));
    }
}
