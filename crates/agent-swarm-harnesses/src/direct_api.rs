//! Direct OpenAI-compatible HTTP inference harness (`/v1/responses` & `/v1/chat/completions`).
//!
//! Runs inside `agent-swarmd` so callers can treat `acp_v1`, `codex`, and
//! `direct_api` through one unified Protobuf RPC & SDK without duplicating
//! HTTP/auth/retry/failover logic in every application.

use crate::driver::{AgentHarnessDriver, LiveSession, SessionContext, TurnOutcome};
use agent_swarm_core::{
    CapsuleTurn, FenceToken, HarnessCapabilities, HarnessKind, Result, SessionCapsule, SessionId, SwarmError,
    SwarmEventKind, TurnRole, Usage,
};
use agent_swarm_sandbox::LeakRedactor;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Default base URL when neither config nor environment overrides it.
pub const DEFAULT_DIRECT_API_BASE_URL: &str = "https://api.openai.com/v1";
/// Default HTTP request timeout in seconds.
pub const DEFAULT_DIRECT_API_TIMEOUT_SECS: u64 = 150;
/// Maximum response payload read from upstream HTTP endpoints (8 MiB).
pub const MAX_DIRECT_API_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Metadata keys honored by [`DirectApiDriver`] when callers pass structured hints.
pub const META_SYSTEM_PROMPT: &str = "system_prompt";
/// Separate user prompt used by [`DirectApiDriver`] when `TaskRequest.prompt` carries
/// a combined envelope for CLI harnesses.
pub const META_USER_PROMPT: &str = "user_prompt";
/// Optional reasoning effort hint (`low` | `medium` | `high` | `xhigh`).
pub const META_REASONING_EFFORT: &str = "reasoning_effort";
/// Optional JSON Schema string for strict structured output.
pub const META_JSON_SCHEMA: &str = "json_schema";
/// Optional JSON Schema name (defaults to `structured_response`).
pub const META_JSON_SCHEMA_NAME: &str = "json_schema_name";

/// Wire endpoint selection for OpenAI-compatible endpoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectApiWireApi {
    /// Try `/v1/responses` first and automatically retry `/v1/chat/completions` on
    /// unsupported-endpoint responses (`400`/`404`/`405`/`422`/`501`).
    #[default]
    Auto,
    /// Use `/v1/responses` exclusively.
    Responses,
    /// Use `/v1/chat/completions` exclusively.
    ChatCompletions,
}

impl DirectApiWireApi {
    fn parse_env(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "responses" | "response" => Some(Self::Responses),
            "chat" | "chat_completions" | "chat-completions" | "completions" => Some(Self::ChatCompletions),
            _ => None,
        }
    }
}

/// Configuration for [`DirectApiDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectApiConfig {
    /// Base URL (e.g. `https://api.example.com/v1`). Falls back to `DIRECT_API_BASE_URL`
    /// or `OPENAI_BASE_URL` in session/daemon env, else [`DEFAULT_DIRECT_API_BASE_URL`].
    #[serde(default)]
    pub base_url: Option<String>,
    /// Explicit `/responses` URL override (falls back to `OPENAI_RESPONSES_URL`).
    #[serde(default)]
    pub responses_url: Option<String>,
    /// Explicit `/chat/completions` URL override (falls back to `OPENAI_CHAT_URL`).
    #[serde(default)]
    pub chat_url: Option<String>,
    /// Default model when `TaskRequest.model` is omitted (falls back to `DIRECT_API_MODEL`
    /// or `OPENAI_MODEL`).
    #[serde(default)]
    pub default_model: Option<String>,
    /// Default reasoning effort (`low` | `medium` | `high` | `xhigh`).
    #[serde(default)]
    pub default_reasoning_effort: Option<String>,
    /// Wire endpoint preference (`auto` | `responses` | `chat_completions`).
    #[serde(default)]
    pub wire_api: DirectApiWireApi,
    /// Per-HTTP-request timeout in seconds (clamped `5..=1800`).
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Allow RFC1918/ULA private HTTP endpoints (loopback is always allowed for local
    /// inference servers; link-local/IMDS/multicast/unspecified are always rejected).
    #[serde(default)]
    pub allow_private_endpoints: bool,
    /// Allow calling remote HTTPS endpoints without a Bearer API key (default: `false`,
    /// fail-closed). Loopback local inference endpoints do not require a key.
    #[serde(default)]
    pub allow_unauthenticated: bool,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_DIRECT_API_TIMEOUT_SECS
}

impl Default for DirectApiConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            responses_url: None,
            chat_url: None,
            default_model: None,
            default_reasoning_effort: None,
            wire_api: DirectApiWireApi::Auto,
            request_timeout_secs: DEFAULT_DIRECT_API_TIMEOUT_SECS,
            allow_private_endpoints: false,
            allow_unauthenticated: false,
        }
    }
}

/// In-process OpenAI-compatible HTTP harness driver.
#[derive(Debug, Clone)]
pub struct DirectApiDriver {
    cfg: DirectApiConfig,
}

impl DirectApiDriver {
    /// Construct a new driver from `cfg`.
    #[must_use]
    pub fn new(cfg: DirectApiConfig) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl AgentHarnessDriver for DirectApiDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::DirectApi
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            streaming: false,
            native_resume: false,
            persistent_process: true,
            cooperative_cancel: true,
            permission_requests: false,
            mcp_servers: false,
            native_capsule_import: false,
        }
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        let session = DirectApiSession::from_context(&self.cfg, ctx)?;
        Ok(Box::new(session))
    }

    async fn resume_session(&self, ctx: SessionContext, _native_handle: &str) -> Result<Box<dyn LiveSession>> {
        self.start_session(ctx).await
    }
}

struct DirectApiSession {
    session_id: SessionId,
    http: reqwest::Client,
    responses_url: String,
    chat_url: String,
    api_key: Option<String>,
    model: String,
    reasoning_effort: Option<String>,
    wire_api: DirectApiWireApi,
    system_prompt: Option<String>,
    explicit_user_prompt: Option<String>,
    json_schema: Option<(String, Value)>,
    redactor: LeakRedactor,
    events_tx: broadcast::Sender<SwarmEventKind>,
    cancel: CancellationToken,
    history: Vec<(TurnRole, String)>,
    used_explicit_user_prompt: bool,
    alive: bool,
}

impl DirectApiSession {
    fn from_context(cfg: &DirectApiConfig, ctx: SessionContext) -> Result<Self> {
        let redactor = ctx.effective_redactor(None);
        let base_raw = cfg
            .base_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| lookup_env(&ctx.env, &["DIRECT_API_BASE_URL", "OPENAI_BASE_URL"]))
            .unwrap_or_else(|| DEFAULT_DIRECT_API_BASE_URL.to_owned());

        let responses_raw = cfg
            .responses_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| lookup_env(&ctx.env, &["DIRECT_API_RESPONSES_URL", "OPENAI_RESPONSES_URL"]))
            .unwrap_or_else(|| join_endpoint(&base_raw, "responses"));

        let chat_raw = cfg
            .chat_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| lookup_env(&ctx.env, &["DIRECT_API_CHAT_URL", "OPENAI_CHAT_URL"]))
            .unwrap_or_else(|| join_endpoint(&base_raw, "chat/completions"));

        let responses_url = validate_upstream_url(&responses_raw, cfg.allow_private_endpoints)?;
        let chat_url = validate_upstream_url(&chat_raw, cfg.allow_private_endpoints)?;

        let api_key = lookup_env(&ctx.env, &["OPENAI_API_KEY", "DIRECT_API_API_KEY"]);
        let is_loopback = is_loopback_url(&responses_url) && is_loopback_url(&chat_url);
        if api_key.is_none() && !is_loopback && !cfg.allow_unauthenticated {
            return Err(SwarmError::Harness(
                "direct_api requires OPENAI_API_KEY (or DIRECT_API_API_KEY) for remote endpoints".into(),
            ));
        }

        let model = ctx
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| cfg.default_model.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned))
            .or_else(|| lookup_env(&ctx.env, &["DIRECT_API_MODEL", "OPENAI_MODEL"]))
            .ok_or_else(|| {
                SwarmError::InvalidRequest("direct_api requires a model (TaskRequest.model or default_model)".into())
            })?;

        let reasoning_effort = ctx
            .metadata
            .get(META_REASONING_EFFORT)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                cfg.default_reasoning_effort.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned)
            })
            .or_else(|| lookup_env(&ctx.env, &["DIRECT_API_REASONING_EFFORT", "OPENAI_REASONING_EFFORT"]));

        let wire_api = lookup_env(&ctx.env, &["DIRECT_API_WIRE_API", "OPENAI_WIRE_API"])
            .and_then(|v| DirectApiWireApi::parse_env(&v))
            .unwrap_or(cfg.wire_api);

        let system_prompt = ctx.metadata.get(META_SYSTEM_PROMPT).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());

        let explicit_user_prompt =
            ctx.metadata.get(META_USER_PROMPT).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());

        let json_schema = match ctx.metadata.get(META_JSON_SCHEMA).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(raw_schema) => {
                let parsed: Value = serde_json::from_str(raw_schema).map_err(|e| {
                    SwarmError::InvalidRequest(format!("invalid `{META_JSON_SCHEMA}` JSON metadata: {e}"))
                })?;
                let schema_name = ctx
                    .metadata
                    .get(META_JSON_SCHEMA_NAME)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("structured_response")
                    .to_owned();
                Some((schema_name, parsed))
            }
            None => None,
        };

        let timeout = Duration::from_secs(cfg.request_timeout_secs.clamp(5, 1800));
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| SwarmError::Harness(format!("failed building direct_api HTTP client: {e}")))?;

        let (events_tx, _) = broadcast::channel(32);
        Ok(Self {
            session_id: ctx.session_id,
            http,
            responses_url,
            chat_url,
            api_key,
            model,
            reasoning_effort,
            wire_api,
            system_prompt,
            explicit_user_prompt,
            json_schema,
            redactor,
            events_tx,
            cancel: CancellationToken::new(),
            history: Vec::new(),
            used_explicit_user_prompt: false,
            alive: true,
        })
    }

    async fn call_responses(&self, user_text: &str) -> std::result::Result<TurnOutcome, UpstreamCallError> {
        let mut input_items = Vec::new();
        for (role, text) in &self.history {
            let role_str = match role {
                TurnRole::Assistant => "assistant",
                TurnRole::System => "system",
                TurnRole::User | TurnRole::Tool => "user",
            };
            input_items.push(json!({ "role": role_str, "content": text }));
        }
        input_items.push(json!({ "role": "user", "content": user_text }));

        let mut body = json!({
            "model": self.model,
            "input": input_items,
        });
        if let Some(ref sys) = self.system_prompt {
            body["instructions"] = Value::String(sys.clone());
        }
        if let Some(ref effort) = self.reasoning_effort {
            body["reasoning"] = json!({ "effort": effort });
        }
        if let Some((ref name, ref schema)) = self.json_schema {
            body["text"] = json!({
                "format": {
                    "type": "json_schema",
                    "name": name,
                    "strict": true,
                    "schema": schema,
                }
            });
        }

        let (status, retry_after_ms, raw) = self.post_json(&self.responses_url, &body).await?;
        if !status.is_success() {
            return Err(classify_http_error("responses", status.as_u16(), retry_after_ms, &raw, &self.redactor));
        }

        let parsed: Value = serde_json::from_slice(&raw)
            .map_err(|e| UpstreamCallError::fatal(SwarmError::Protocol(format!("responses invalid JSON: {e}"))))?;
        let text = extract_responses_text(&parsed).ok_or_else(|| {
            UpstreamCallError::fatal(SwarmError::Protocol("responses payload missing assistant text".into()))
        })?;
        let usage = extract_usage(&parsed);
        let stop_reason =
            parsed.get("status").and_then(Value::as_str).map_or_else(|| "end_turn".to_owned(), ToOwned::to_owned);
        Ok(TurnOutcome { text: self.redactor.redact(&text), stop_reason, usage, ..TurnOutcome::default() })
    }

    async fn call_chat_completions(&self, user_text: &str) -> std::result::Result<TurnOutcome, UpstreamCallError> {
        let mut messages = Vec::new();
        if let Some(ref sys) = self.system_prompt {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        for (role, text) in &self.history {
            let role_str = match role {
                TurnRole::Assistant => "assistant",
                TurnRole::System => "system",
                TurnRole::User | TurnRole::Tool => "user",
            };
            messages.push(json!({ "role": role_str, "content": text }));
        }
        messages.push(json!({ "role": "user", "content": user_text }));

        let mut body = json!({
            "model": self.model,
            "messages": messages,
        });
        if let Some(ref effort) = self.reasoning_effort {
            body["reasoning_effort"] = Value::String(effort.clone());
        }
        if let Some((ref name, ref schema)) = self.json_schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": name,
                    "strict": true,
                    "schema": schema,
                }
            });
        }

        let (status, retry_after_ms, raw) = self.post_json(&self.chat_url, &body).await?;
        if !status.is_success() {
            return Err(classify_http_error("chat/completions", status.as_u16(), retry_after_ms, &raw, &self.redactor));
        }

        let parsed: Value = serde_json::from_slice(&raw).map_err(|e| {
            UpstreamCallError::fatal(SwarmError::Protocol(format!("chat/completions invalid JSON: {e}")))
        })?;
        let text = extract_chat_text(&parsed).ok_or_else(|| {
            UpstreamCallError::fatal(SwarmError::Protocol("chat/completions payload missing assistant content".into()))
        })?;
        let usage = extract_usage(&parsed);
        let stop_reason = parsed
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("finish_reason"))
            .and_then(Value::as_str)
            .map_or_else(|| "end_turn".to_owned(), ToOwned::to_owned);
        Ok(TurnOutcome { text: self.redactor.redact(&text), stop_reason, usage, ..TurnOutcome::default() })
    }

    async fn post_json(
        &self,
        url: &str,
        body: &Value,
    ) -> std::result::Result<(reqwest::StatusCode, Option<u64>, Vec<u8>), UpstreamCallError> {
        let mut req = self.http.post(url).json(body);
        if let Some(ref key) = self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(UpstreamCallError::fatal(SwarmError::Cancelled)),
            res = req.send() => res.map_err(|e| {
                UpstreamCallError::fatal(SwarmError::Harness(self.redactor.redact(&format!("direct_api transport error: {e}"))))
            })?,
        };
        let status = resp.status();
        let retry_after_ms = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1_000));

        let bytes = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(UpstreamCallError::fatal(SwarmError::Cancelled)),
            res = resp.bytes() => res.map_err(|e| {
                UpstreamCallError::fatal(SwarmError::Harness(self.redactor.redact(&format!("direct_api body read error: {e}"))))
            })?,
        };
        if bytes.len() > MAX_DIRECT_API_RESPONSE_BYTES {
            return Err(UpstreamCallError::fatal(SwarmError::Protocol(format!(
                "direct_api response exceeded {} bytes",
                MAX_DIRECT_API_RESPONSE_BYTES
            ))));
        }
        Ok((status, retry_after_ms, bytes.to_vec()))
    }
}

#[async_trait]
impl LiveSession for DirectApiSession {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn kind(&self) -> HarnessKind {
        HarnessKind::DirectApi
    }

    fn native_handle(&self) -> Option<String> {
        None
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        if !self.alive {
            return Err(SwarmError::Harness("direct_api session is closed".into()));
        }
        if self.cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }

        let effective_user = if !self.used_explicit_user_prompt {
            self.used_explicit_user_prompt = true;
            self.explicit_user_prompt.as_deref().unwrap_or(text).to_owned()
        } else {
            text.to_owned()
        };

        let res = match self.wire_api {
            DirectApiWireApi::Responses => self.call_responses(&effective_user).await,
            DirectApiWireApi::ChatCompletions => self.call_chat_completions(&effective_user).await,
            DirectApiWireApi::Auto => match self.call_responses(&effective_user).await {
                Ok(out) => Ok(out),
                Err(err) if err.retry_chat_completions => self.call_chat_completions(&effective_user).await,
                Err(err) => Err(err),
            },
        };

        match res {
            Ok(outcome) => {
                self.history.push((TurnRole::User, effective_user));
                self.history.push((TurnRole::Assistant, outcome.text.clone()));
                let _ = self.events_tx.send(SwarmEventKind::AgentMessageChunk { text: outcome.text.clone() });
                Ok(outcome)
            }
            Err(err) => {
                if matches!(err.err, SwarmError::Cancelled) {
                    self.cancel = CancellationToken::new();
                }
                Err(err.err)
            }
        }
    }

    fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn events(&self) -> broadcast::Receiver<SwarmEventKind> {
        self.events_tx.subscribe()
    }

    async fn export_capsule(&self) -> Result<SessionCapsule> {
        let mut capsule = SessionCapsule::new(self.session_id.clone(), HarnessKind::DirectApi, FenceToken::ZERO);
        for (role, text) in &self.history {
            capsule.turns.push(CapsuleTurn { role: *role, content: text.clone() });
        }
        Ok(capsule)
    }

    fn is_alive(&mut self) -> bool {
        self.alive
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        self.alive = false;
        self.cancel.cancel();
        Ok(())
    }
}

struct UpstreamCallError {
    err: SwarmError,
    retry_chat_completions: bool,
}

impl UpstreamCallError {
    fn fatal(err: SwarmError) -> Self {
        Self { err, retry_chat_completions: false }
    }
}

fn classify_http_error(
    endpoint_label: &str,
    status: u16,
    retry_after_ms: Option<u64>,
    raw: &[u8],
    redactor: &LeakRedactor,
) -> UpstreamCallError {
    let snippet_raw = String::from_utf8_lossy(raw);
    let snippet: String = redactor.redact(&snippet_raw).chars().take(400).collect();
    let lower = snippet.to_ascii_lowercase();

    if status == 429
        || lower.contains("rate_limit_exceeded")
        || lower.contains("insufficient_quota")
        || lower.contains("quota exceeded")
    {
        return UpstreamCallError::fatal(SwarmError::QuotaExhausted { retry_after_ms });
    }

    let retry_chat_completions = endpoint_label == "responses" && matches!(status, 400 | 404 | 405 | 422 | 501);
    UpstreamCallError {
        err: SwarmError::Harness(format!("direct_api {endpoint_label} HTTP {status}: {snippet}")),
        retry_chat_completions,
    }
}

fn lookup_env(session_env: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(v) = session_env.get(*key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return Some(v.to_owned());
        }
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn join_endpoint(base: &str, suffix: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    let suffix = suffix.trim_start_matches('/');
    format!("{trimmed}/{suffix}")
}

fn is_rfc1918_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn is_link_local_or_imds(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 169 && o[1] == 254) || (o == [100, 100, 100, 200])
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_loopback_url(url_str: &str) -> bool {
    let Ok(parsed) = Url::parse(url_str) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_upstream_url(raw: &str, allow_private_endpoints: bool) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| SwarmError::InvalidRequest(format!("invalid direct_api URL `{trimmed}`: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SwarmError::InvalidRequest(format!(
            "direct_api URL scheme `{}` must be http or https",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SwarmError::InvalidRequest("direct_api URL must not contain embedded credentials".into()));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| SwarmError::InvalidRequest("direct_api URL missing host".into()))?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        let mapped = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            other => other,
        };
        if mapped.is_unspecified() || mapped.is_multicast() || is_link_local_or_imds(mapped) {
            return Err(SwarmError::EgressBlocked(format!(
                "direct_api endpoint `{host}` blocked (unspecified/multicast/link-local/IMDS)"
            )));
        }
        let is_private = match mapped {
            IpAddr::V4(v4) => is_rfc1918_v4(v4),
            IpAddr::V6(v6) => is_ula_v6(v6),
        };
        if is_private && !allow_private_endpoints {
            return Err(SwarmError::EgressBlocked(format!(
                "direct_api private endpoint `{host}` blocked unless allow_private_endpoints=true"
            )));
        }
    } else if host == "metadata" || host == "metadata.internal" || host.ends_with(".metadata.internal") {
        return Err(SwarmError::EgressBlocked(format!("direct_api metadata host `{host}` blocked")));
    }

    if parsed.scheme() == "http" && !is_loopback_url(trimmed) && !allow_private_endpoints {
        return Err(SwarmError::InvalidRequest(
            "direct_api requires https:// for non-loopback endpoints (or allow_private_endpoints=true)".into(),
        ));
    }

    Ok(parsed.to_string())
}

fn extract_responses_text(val: &Value) -> Option<String> {
    if let Some(s) = val.get("output_text").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_owned());
    }
    let mut chunks = Vec::new();
    if let Some(items) = val.get("output").and_then(Value::as_array) {
        for item in items {
            if let Some(parts) = item.get("content").and_then(Value::as_array) {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        chunks.push(t);
                    }
                }
            }
        }
    }
    let joined = chunks.join("");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn extract_chat_text(val: &Value) -> Option<String> {
    let msg = val.get("choices")?.as_array()?.first()?.get("message")?;
    if let Some(s) = msg.get("content").and_then(Value::as_str) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(parts) = msg.get("content").and_then(Value::as_array) {
        let joined: String = parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect();
        let trimmed = joined.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn extract_usage(val: &Value) -> Usage {
    let Some(u) = val.get("usage").and_then(Value::as_object) else {
        return Usage::default();
    };
    let input_tokens = u.get("input_tokens").or_else(|| u.get("prompt_tokens")).and_then(Value::as_u64).unwrap_or(0);
    let output_tokens =
        u.get("output_tokens").or_else(|| u.get("completion_tokens")).and_then(Value::as_u64).unwrap_or(0);
    let cached_input_tokens = u
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| u.get("prompt_tokens_details").and_then(|d| d.get("cached_tokens")))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Usage { input_tokens, output_tokens, cached_input_tokens, cost_micro_usd: 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[derive(Clone, Default)]
    struct CapturedCalls {
        responses_bodies: Arc<Mutex<Vec<Value>>>,
        chat_bodies: Arc<Mutex<Vec<Value>>>,
        fail_responses_404: bool,
        return_429: bool,
    }

    async fn handle_responses(
        State(st): State<CapturedCalls>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, HeaderMap, Json<Value>) {
        st.responses_bodies.lock().unwrap().push(body);
        if st.return_429 {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert("retry-after", "7".parse().unwrap());
            return (
                StatusCode::TOO_MANY_REQUESTS,
                resp_headers,
                Json(json!({"error": {"message": "rate_limit_exceeded"}})),
            );
        }
        if st.fail_responses_404 {
            return (StatusCode::NOT_FOUND, HeaderMap::new(), Json(json!({"error": "responses unsupported"})));
        }
        let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert_eq!(auth, "Bearer canary-direct-api-key");
        (
            StatusCode::OK,
            HeaderMap::new(),
            Json(json!({
                "status": "completed",
                "output_text": "{\"decision\":\"push\"}",
                "usage": {"input_tokens": 42, "output_tokens": 11}
            })),
        )
    }

    async fn handle_chat(State(st): State<CapturedCalls>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
        st.chat_bodies.lock().unwrap().push(body);
        (
            StatusCode::OK,
            Json(json!({
                "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "{\"decision\":\"fallback_chat\"}"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 8}
            })),
        )
    }

    async fn spawn_server(st: CapturedCalls) -> String {
        let app = Router::new()
            .route("/v1/responses", post(handle_responses))
            .route("/v1/chat/completions", post(handle_chat))
            .with_state(st);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}/v1")
    }

    #[tokio::test]
    async fn responses_api_passes_system_schema_effort_and_tracks_usage() {
        let state = CapturedCalls::default();
        let base_url = spawn_server(state.clone()).await;
        let driver = DirectApiDriver::new(DirectApiConfig {
            base_url: Some(base_url),
            default_model: Some("test-model".into()),
            ..DirectApiConfig::default()
        });
        let mut meta = BTreeMap::new();
        meta.insert(META_SYSTEM_PROMPT.into(), "You are a strict JSON analyst.".into());
        meta.insert(META_USER_PROMPT.into(), "Analyze event 1.".into());
        meta.insert(META_REASONING_EFFORT.into(), "medium".into());
        meta.insert(META_JSON_SCHEMA.into(), r#"{"type":"object","properties":{"decision":{"type":"string"}}}"#.into());
        meta.insert(META_JSON_SCHEMA_NAME.into(), "news_triage".into());

        let ctx = SessionContext::new(SessionId::new("sess-1"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", "canary-direct-api-key")
            .with_metadata(meta);

        let mut sess = driver.start_session(ctx).await.unwrap();
        let out = sess.prompt("combined prompt ignored on turn 1 when META_USER_PROMPT is set").await.unwrap();
        assert_eq!(out.text, r#"{"decision":"push"}"#);
        assert_eq!(out.usage.input_tokens, 42);
        assert_eq!(out.usage.output_tokens, 11);

        {
            let bodies = state.responses_bodies.lock().unwrap();
            assert_eq!(bodies.len(), 1);
            assert_eq!(bodies[0]["instructions"], "You are a strict JSON analyst.");
            assert_eq!(bodies[0]["reasoning"]["effort"], "medium");
            assert_eq!(bodies[0]["text"]["format"]["name"], "news_triage");
            assert_eq!(bodies[0]["input"][0]["content"], "Analyze event 1.");
        }
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn auto_mode_falls_back_from_responses_404_to_chat_completions() {
        let state = CapturedCalls { fail_responses_404: true, ..CapturedCalls::default() };
        let base_url = spawn_server(state.clone()).await;
        let driver = DirectApiDriver::new(DirectApiConfig {
            base_url: Some(base_url),
            default_model: Some("test-model".into()),
            ..DirectApiConfig::default()
        });
        let ctx = SessionContext::new(SessionId::new("sess-2"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", "canary-direct-api-key");
        let mut sess = driver.start_session(ctx).await.unwrap();
        let out = sess.prompt("hello").await.unwrap();
        assert_eq!(out.text, r#"{"decision":"fallback_chat"}"#);
        assert_eq!(state.responses_bodies.lock().unwrap().len(), 1);
        assert_eq!(state.chat_bodies.lock().unwrap().len(), 1);
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn http_429_maps_to_quota_exhausted_with_retry_after() {
        let state = CapturedCalls { return_429: true, ..CapturedCalls::default() };
        let base_url = spawn_server(state).await;
        let driver = DirectApiDriver::new(DirectApiConfig {
            base_url: Some(base_url),
            default_model: Some("test-model".into()),
            ..DirectApiConfig::default()
        });
        let ctx = SessionContext::new(SessionId::new("sess-3"), std::env::temp_dir())
            .with_env("OPENAI_API_KEY", "canary-direct-api-key");
        let mut sess = driver.start_session(ctx).await.unwrap();
        let err = sess.prompt("hello").await.unwrap_err();
        assert!(matches!(err, SwarmError::QuotaExhausted { retry_after_ms: Some(7_000) }), "got {err:?}");
    }

    #[test]
    fn ssrf_guard_blocks_imds_private_and_cleartext_remote() {
        assert!(validate_upstream_url("http://169.254.169.254/latest/meta-data", true).is_err());
        assert!(validate_upstream_url("http://10.0.0.5:8080/v1/responses", false).is_err());
        assert!(validate_upstream_url("http://api.example.com/v1/responses", false).is_err());
        assert!(validate_upstream_url("https://user:pass@api.example.com/v1/responses", false).is_err());
        assert!(validate_upstream_url("https://api.example.com/v1/responses", false).is_ok());
        assert!(validate_upstream_url("http://127.0.0.1:11434/v1/chat/completions", false).is_ok());
        assert!(validate_upstream_url("http://10.0.0.5:8080/v1/responses", true).is_ok());
    }
}
