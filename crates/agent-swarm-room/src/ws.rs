//! Ticket-authenticated async WebSocket client for `agent-room` sessions.

use crate::client::{AgentRoomClient, is_loopback_host, validate_segment};
use crate::error::RoomError;
use crate::models::{
    RoomConnectedInfo, RoomWsCommand, RoomWsEvent, RoomWsPostMessage, WsTicketRequest, WsTicketResponse,
};
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use serde::Serialize;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};
use url::Url;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WS_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const MAX_WS_WRITE_BUFFER_BYTES: usize = 2 * 1024 * 1024;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsWriter = SplitSink<WsStream, Message>;
type WsReader = SplitStream<WsStream>;

/// Target selection for connecting [`RoomWsClient`].
#[derive(Clone)]
pub enum RoomWsTarget {
    /// Minted relative `ws_path` returned by `POST /v1/rooms/:roomId/ws-ticket`.
    WsPath(String),
    /// Explicit `room_id` and single-use `ticket`.
    Ticket { room_id: String, ticket: String },
}

impl fmt::Debug for RoomWsTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WsPath(path) => f.debug_tuple("WsPath").field(&redact_ticket_text(path)).finish(),
            Self::Ticket { room_id, ticket: _ } => {
                f.debug_struct("Ticket").field("room_id", room_id).field("ticket", &"[REDACTED]").finish()
            }
        }
    }
}

/// Configuration for connecting [`RoomWsClient`].
#[derive(Clone)]
pub struct RoomWsConfig {
    /// Service base URL (`https://`, `wss://`, or loopback `http://`/`ws://`).
    pub base_url: String,
    /// Single-use ticket target (never embeds API keys).
    pub target: RoomWsTarget,
    /// When `true`, client operates strictly as a read-only observer and rejects outbound writes.
    pub read_only: bool,
    /// Timeout waiting for TCP/TLS/WS handshake and initial `room.connected` frame.
    pub connect_timeout: Duration,
}

impl fmt::Debug for RoomWsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomWsConfig")
            .field("base_url", &redact_base_url_for_debug(&self.base_url))
            .field("target", &self.target)
            .field("read_only", &self.read_only)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl RoomWsConfig {
    /// Create a WebSocket config from a minted [`WsTicketResponse`].
    #[must_use]
    pub fn from_ticket_response(base_url: impl Into<String>, ticket_resp: &WsTicketResponse) -> Self {
        Self {
            base_url: base_url.into(),
            target: RoomWsTarget::WsPath(ticket_resp.ws_path.clone()),
            read_only: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Create a WebSocket config from explicit `room_id` and single-use `ticket`.
    #[must_use]
    pub fn from_ticket(base_url: impl Into<String>, room_id: impl Into<String>, ticket: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            target: RoomWsTarget::Ticket { room_id: room_id.into(), ticket: ticket.into() },
            read_only: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Enable or disable strict read-only observer mode.
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Override connection and handshake timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

#[derive(Serialize)]
struct WireThreadMessageFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    #[serde(flatten)]
    payload: &'a RoomWsPostMessage,
}

pub(crate) fn redact_ticket_text(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("ticket=") {
        let val_start = cursor + rel + "ticket=".len();
        out.push_str(&input[cursor..val_start]);
        let rest = &input[val_start..];
        let val_len = rest
            .find(|c: char| matches!(c, '&' | '#' | '"' | '\'' | ')' | ']') || c.is_whitespace())
            .unwrap_or(rest.len());
        out.push_str("[REDACTED]");
        cursor = val_start + val_len;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_raw_userinfo_fallback(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    while let Some(rel) = input[idx..].find("://") {
        let scheme_end = idx + rel + 3;
        out.push_str(&input[idx..scheme_end]);
        let rest = &input[scheme_end..];
        let auth_end = rest.find(['/', '?', '#', '"', '\'', ')', ']']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("REDACTED@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        idx = scheme_end + auth_end;
    }
    out.push_str(&input[idx..]);
    out
}

fn redact_base_url_for_debug(raw: &str) -> String {
    let ticket_redacted = redact_ticket_text(raw);
    if let Ok(mut parsed) = Url::parse(ticket_redacted.trim()) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("REDACTED");
            let _ = parsed.set_password(None);
            return parsed.to_string();
        }
        return ticket_redacted;
    }
    redact_raw_userinfo_fallback(&ticket_redacted)
}

fn contains_forbidden_percent_encoding(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                let decoded = ((h << 4) | l) as u8;
                if decoded <= 0x1f || decoded == 0x7f || matches!(decoded, b'.' | b'%' | b'/' | b'\\') {
                    return true;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn decode_percent_segment_strict(raw: &str) -> Result<String, RoomError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(RoomError::InvalidConfig("ws_path contains incomplete percent-encoding".to_owned()));
            }
            let Some(hi) = (bytes[i + 1] as char).to_digit(16) else {
                return Err(RoomError::InvalidConfig("ws_path contains invalid percent-encoding".to_owned()));
            };
            let Some(lo) = (bytes[i + 2] as char).to_digit(16) else {
                return Err(RoomError::InvalidConfig("ws_path contains invalid percent-encoding".to_owned()));
            };
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| RoomError::InvalidConfig("ws_path room_id is not valid UTF-8".to_owned()))
}

/// Validate a minted `ws_path` (e.g. `/v1/rooms/:roomId/ws?ticket=...`).
pub fn validate_ws_path(ws_path: &str) -> Result<String, RoomError> {
    if ws_path.bytes().any(|b| b.is_ascii_control()) || ws_path.chars().any(char::is_whitespace) {
        return Err(RoomError::InvalidConfig("ws_path must not contain control characters or whitespace".to_owned()));
    }
    if !ws_path.starts_with("/v1/rooms/")
        || ws_path.contains('#')
        || ws_path.contains("..")
        || ws_path.contains('\\')
        || contains_forbidden_percent_encoding(ws_path)
    {
        return Err(RoomError::InvalidConfig(
            "ws_path must be a clean /v1/rooms/:roomId/ws?ticket=... path without traversal or fragments".to_owned(),
        ));
    }
    let Some((raw_path, raw_query)) = ws_path.split_once('?') else {
        return Err(RoomError::InvalidConfig(
            "ws_path must carry a single lowercase ticket query parameter".to_owned(),
        ));
    };
    if raw_query.contains('?') {
        return Err(RoomError::InvalidConfig("ws_path query must not contain extra '?' characters".to_owned()));
    }
    let raw_segs: Vec<&str> = raw_path.split('/').collect();
    if raw_segs.len() != 5
        || !raw_segs[0].is_empty()
        || raw_segs[1] != "v1"
        || raw_segs[2] != "rooms"
        || raw_segs[4] != "ws"
    {
        return Err(RoomError::InvalidConfig("ws_path must match /v1/rooms/<room_id>/ws".to_owned()));
    }
    let decoded_room = decode_percent_segment_strict(raw_segs[3])?;
    let validated_room = validate_segment(&decoded_room, "room_id")?;
    if validated_room != decoded_room {
        return Err(RoomError::InvalidConfig("ws_path room_id must not contain surrounding whitespace".to_owned()));
    }
    if raw_query.contains('&') {
        return Err(RoomError::InvalidConfig(
            "ws_path must contain strictly one lowercase ticket query parameter".to_owned(),
        ));
    }
    let Some((raw_key, raw_val)) = raw_query.split_once('=') else {
        return Err(RoomError::InvalidConfig("ws_path must carry a non-empty single-use ticket".to_owned()));
    };
    if raw_key != "ticket" || raw_val.is_empty() {
        return Err(RoomError::InvalidConfig(
            "ws_path must contain strictly one lowercase ticket query parameter".to_owned(),
        ));
    }

    let candidate = format!("wss://example.invalid{ws_path}");
    let parsed =
        Url::parse(&candidate).map_err(|e| RoomError::InvalidConfig(format!("invalid ws_path syntax: {e}")))?;
    if parsed.host_str() != Some("example.invalid") || parsed.path() != raw_path {
        return Err(RoomError::InvalidConfig("ws_path must match /v1/rooms/<room_id>/ws".to_owned()));
    }
    let pairs: Vec<(String, String)> = parsed.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if pairs.len() != 1 || pairs[0].0 != "ticket" || pairs[0].1.trim().is_empty() {
        return Err(RoomError::InvalidConfig(
            "ws_path must contain strictly one non-empty lowercase ticket parameter".to_owned(),
        ));
    }
    Ok(ws_path.to_owned())
}

/// Build and validate a ticket-authenticated `ws://` or `wss://` URL.
pub fn build_ws_url(base_url: &str, target: &RoomWsTarget) -> Result<Url, RoomError> {
    if base_url.bytes().any(|b| b.is_ascii_control()) {
        return Err(RoomError::InvalidConfig("base_url must not contain control characters".to_owned()));
    }
    let trimmed = base_url.trim().trim_end_matches('/');
    let mut base = Url::parse(trimmed).map_err(|e| RoomError::InvalidConfig(format!("invalid base_url: {e}")))?;
    if !base.username().is_empty() || base.password().is_some() {
        return Err(RoomError::InvalidConfig("base_url must not contain embedded credentials".to_owned()));
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err(RoomError::InvalidConfig("base_url must not contain query parameters or fragments".to_owned()));
    }
    let Some(host) = base.host_str() else {
        return Err(RoomError::InvalidConfig("base_url must include a host".to_owned()));
    };
    let ws_scheme = match base.scheme() {
        "https" | "wss" => "wss",
        "http" | "ws" if is_loopback_host(host) => "ws",
        _ => {
            return Err(RoomError::InvalidConfig(
                "base_url must use https:// or wss:// (http:// and ws:// are allowed only for loopback addresses)"
                    .to_owned(),
            ));
        }
    };
    base.set_scheme(ws_scheme)
        .map_err(|_| RoomError::InvalidConfig("failed to normalize WebSocket scheme".to_owned()))?;
    let origin = base.as_str().trim_end_matches('/');

    let path_and_query = match target {
        RoomWsTarget::WsPath(raw) => validate_ws_path(raw)?,
        RoomWsTarget::Ticket { room_id, ticket } => {
            let rid = validate_segment(room_id, "room_id")?;
            if ticket.bytes().any(|b| b.is_ascii_control())
                || ticket.chars().any(char::is_whitespace)
                || ticket.is_empty()
            {
                return Err(RoomError::InvalidConfig(
                    "single-use ticket must be non-empty without control characters or whitespace".to_owned(),
                ));
            }
            let encoded_ticket: String = url::form_urlencoded::byte_serialize(ticket.as_bytes()).collect();
            format!("/v1/rooms/{rid}/ws?ticket={encoded_ticket}")
        }
    };

    Url::parse(&format!("{origin}{path_and_query}"))
        .map_err(|e| RoomError::InvalidConfig(format!("failed to construct WebSocket URL: {e}")))
}

fn map_ws_transport_error(err: &tokio_tungstenite::tungstenite::Error) -> RoomError {
    use tokio_tungstenite::tungstenite::Error as WsErr;
    match err {
        WsErr::Http(resp) => {
            let status = resp.status().as_u16();
            let code = format!("HTTP_{status}");
            let message = format!("WebSocket upgrade failed with HTTP {status}");
            match status {
                401 => RoomError::Unauthorized { code, message },
                403 => RoomError::Forbidden { code, message },
                404 => RoomError::NotFound { code, message },
                _ => RoomError::Api { status, code, message },
            }
        }
        WsErr::HttpFormat(e) => RoomError::Http(redact_ticket_text(&format!("WebSocket HTTP format error: {e}"))),
        WsErr::Tls(e) => RoomError::Http(redact_ticket_text(&format!("WebSocket TLS error: {e}"))),
        WsErr::Io(e) => RoomError::Http(redact_ticket_text(&format!("WebSocket I/O error: {e}"))),
        WsErr::Protocol(e) => RoomError::Http(redact_ticket_text(&format!("WebSocket protocol error: {e}"))),
        WsErr::Utf8 => RoomError::Deserialize("WebSocket text frame was not valid UTF-8".to_owned()),
        WsErr::ConnectionClosed | WsErr::AlreadyClosed => RoomError::Http("WebSocket connection closed".to_owned()),
        other => RoomError::Http(redact_ticket_text(&other.to_string())),
    }
}

fn parse_text_frame(raw: &str) -> Result<RoomWsEvent, RoomError> {
    if raw == "pong" {
        return Ok(RoomWsEvent::Pong);
    }
    serde_json::from_str::<RoomWsEvent>(raw)
        .map_err(|e| RoomError::Deserialize(format!("invalid WebSocket event JSON: {e}")))
}

async fn read_next_event(reader: &mut WsReader) -> Result<Option<RoomWsEvent>, RoomError> {
    loop {
        match reader.next().await {
            Some(Ok(Message::Text(text))) => return parse_text_frame(&text).map(Some),
            Some(Ok(Message::Binary(_))) => {
                return Err(RoomError::Deserialize("unexpected binary WebSocket frame".to_owned()));
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            Some(Ok(Message::Close(_))) | None => return Ok(None),
            Some(Err(err)) => return Err(map_ws_transport_error(&err)),
        }
    }
}

/// Async WebSocket client for bounded-time `agent-room` sessions.
pub struct RoomWsClient {
    ws_url_redacted: String,
    read_only: bool,
    connected: RoomConnectedInfo,
    io_timeout: Duration,
    close_timeout: Duration,
    reader: Mutex<WsReader>,
    writer: Arc<Mutex<Option<WsWriter>>>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for RoomWsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomWsClient")
            .field("ws_url", &self.ws_url_redacted)
            .field("read_only", &self.is_read_only())
            .field("connected", &self.connected)
            .field("closed", &self.closed.load(Ordering::SeqCst))
            .finish()
    }
}

impl RoomWsClient {
    /// Connect using a validated single-use ticket config and wait for `room.connected`.
    pub async fn connect(config: RoomWsConfig) -> Result<Self, RoomError> {
        let ws_url = build_ws_url(&config.base_url, &config.target)?;
        let ws_url_redacted = redact_ticket_text(ws_url.as_str());
        let timeout = if config.connect_timeout.is_zero() { DEFAULT_CONNECT_TIMEOUT } else { config.connect_timeout };
        let deadline = tokio::time::Instant::now().checked_add(timeout).ok_or_else(|| {
            RoomError::InvalidConfig("connect_timeout exceeds maximum representable deadline".to_owned())
        })?;
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_WS_FRAME_BYTES))
            .max_write_buffer_size(MAX_WS_WRITE_BUFFER_BYTES);

        let (stream, _) =
            tokio::time::timeout_at(deadline, connect_async_with_config(ws_url.as_str(), Some(ws_config), false))
                .await
                .map_err(|_| RoomError::Http("timed out establishing WebSocket connection".to_owned()))?
                .map_err(|e| map_ws_transport_error(&e))?;

        let (writer, mut reader) = stream.split();
        let connected_event = tokio::time::timeout_at(deadline, read_next_event(&mut reader))
            .await
            .map_err(|_| RoomError::Http("timed out waiting for room.connected".to_owned()))??;

        let expected_room_id = match &config.target {
            RoomWsTarget::Ticket { room_id, .. } => room_id.trim().to_owned(),
            RoomWsTarget::WsPath(p) => {
                let path_only = p.split_once('?').map_or(p.as_str(), |(l, _)| l);
                path_only.split('/').nth(3).unwrap_or_default().to_owned()
            }
        };
        let connected = match connected_event {
            Some(RoomWsEvent::RoomConnected { room_id, tenant_id, agent_id, open_threads }) => {
                if !expected_room_id.is_empty() && room_id != expected_room_id {
                    return Err(RoomError::Api {
                        status: 502,
                        code: "room_id_mismatch".to_owned(),
                        message: format!(
                            "websocket connected to unexpected room `{room_id}` (expected `{expected_room_id}`)"
                        ),
                    });
                }
                RoomConnectedInfo { room_id, tenant_id, agent_id, open_threads }
            }
            Some(RoomWsEvent::Error { status, code, message, .. }) => {
                return Err(match status {
                    Some(401) => RoomError::Unauthorized { code, message },
                    Some(403) => RoomError::Forbidden { code, message },
                    Some(404) => RoomError::NotFound { code, message },
                    Some(st) => RoomError::Api { status: st, code, message },
                    None => RoomError::Api { status: 400, code, message },
                });
            }
            Some(other) => {
                return Err(RoomError::Deserialize(format!("expected room.connected handshake frame, got {other:?}")));
            }
            None => {
                return Err(RoomError::Http("WebSocket closed before receiving room.connected".to_owned()));
            }
        };

        Ok(Self {
            ws_url_redacted,
            read_only: config.read_only,
            connected,
            io_timeout: timeout,
            close_timeout: DEFAULT_CLOSE_TIMEOUT.min(timeout),
            reader: Mutex::new(reader),
            writer: Arc::new(Mutex::new(Some(writer))),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Handshake metadata from the initial `room.connected` frame.
    #[must_use]
    pub fn connected_info(&self) -> &RoomConnectedInfo {
        &self.connected
    }

    /// Authenticated `agent_id` bound to the single-use ticket, or `None` for observer sockets.
    #[must_use]
    pub fn bound_agent_id(&self) -> Option<&str> {
        self.connected.agent_id.as_deref().map(str::trim).filter(|id| !id.is_empty())
    }

    /// Returns `true` if configured read-only or connected via an observer-only ticket.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only || self.bound_agent_id().is_none()
    }

    /// Returns `true` once closed cleanly or upon transport closure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Receive the next decoded [`RoomWsEvent`], or `Ok(None)` when cleanly closed.
    pub async fn recv(&self) -> Result<Option<RoomWsEvent>, RoomError> {
        if self.is_closed() {
            return Ok(None);
        }
        let mut reader = self.reader.lock().await;
        if self.is_closed() {
            return Ok(None);
        }
        match read_next_event(&mut reader).await {
            Ok(Some(ev)) => Ok(Some(ev)),
            Ok(None) => {
                self.closed.store(true, Ordering::SeqCst);
                Ok(None)
            }
            Err(err) => {
                if !matches!(err, RoomError::Deserialize(_)) {
                    self.closed.store(true, Ordering::SeqCst);
                }
                Err(err)
            }
        }
    }

    /// Send an outbound [`RoomWsCommand`].
    pub async fn send(&self, cmd: RoomWsCommand) -> Result<(), RoomError> {
        match cmd {
            RoomWsCommand::Ping => self.ping().await,
            RoomWsCommand::ThreadMessage(msg) => self.send_thread_message(&msg).await,
        }
    }

    /// Send a heartbeat `"ping"` frame (server responds with [`RoomWsEvent::Pong`]).
    pub async fn ping(&self) -> Result<(), RoomError> {
        self.send_raw(Message::Text("ping".into())).await
    }

    /// Send a typed `"thread.message"` frame, enforcing observer read-only and bound `agent_id` rules client-side.
    pub async fn send_thread_message(&self, msg: &RoomWsPostMessage) -> Result<(), RoomError> {
        if self.is_closed() {
            return Err(RoomError::Http("WebSocket connection is closed".to_owned()));
        }
        if self.read_only {
            return Err(RoomError::Forbidden {
                code: "READ_ONLY_CLIENT".to_owned(),
                message: "WebSocket client is configured in read-only observer mode".to_owned(),
            });
        }
        let Some(bound_agent_id) = self.bound_agent_id() else {
            return Err(RoomError::Forbidden {
                code: "AGENT_IDENTITY_REQUIRED".to_owned(),
                message: "WebSocket ticket is not bound to an agent_id (observer-only)".to_owned(),
            });
        };
        if let Some(explicit) = msg.agent_id.as_deref() {
            if explicit.bytes().any(|b| b.is_ascii_control()) || explicit.trim() != bound_agent_id {
                return Err(RoomError::Forbidden {
                    code: "AGENT_ID_MISMATCH".to_owned(),
                    message: "WebSocket frame agent_id does not match authenticated agent_id".to_owned(),
                });
            }
        }
        if msg.thread_id.bytes().any(|b| b.is_ascii_control()) || msg.thread_id.trim().is_empty() {
            return Err(RoomError::InvalidConfig("thread_id must be non-empty without control characters".to_owned()));
        }
        if msg.summary.trim().is_empty() {
            return Err(RoomError::InvalidConfig("summary must not be empty".to_owned()));
        }

        let payload = WireThreadMessageFrame { frame_type: "thread.message", payload: msg };
        let json = serde_json::to_string(&payload)
            .map_err(|e| RoomError::Deserialize(format!("failed to encode thread.message: {e}")))?;
        self.send_raw(Message::Text(json.into())).await
    }

    async fn send_raw(&self, msg: Message) -> Result<(), RoomError> {
        if self.is_closed() {
            return Err(RoomError::Http("WebSocket connection is closed".to_owned()));
        }
        match tokio::time::timeout(self.io_timeout, async {
            let mut guard = self.writer.lock().await;
            if self.is_closed() {
                return Err(RoomError::Http("WebSocket connection is closed".to_owned()));
            }
            let Some(writer) = guard.as_mut() else {
                self.closed.store(true, Ordering::SeqCst);
                return Err(RoomError::Http("WebSocket connection is closed".to_owned()));
            };
            writer.send(msg).await.map_err(|err| {
                self.closed.store(true, Ordering::SeqCst);
                let _ = guard.take();
                map_ws_transport_error(&err)
            })
        })
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.closed.store(true, Ordering::SeqCst);
                if let Ok(mut guard) = self.writer.try_lock() {
                    let _ = guard.take();
                }
                Err(RoomError::Http("timed out sending WebSocket frame".to_owned()))
            }
        }
    }

    /// Gracefully send a WebSocket close frame and close the underlying stream.
    pub async fn close(&self) -> Result<(), RoomError> {
        let already_closed = self.closed.swap(true, Ordering::SeqCst);
        let close_timeout = self.close_timeout;
        let _ = tokio::time::timeout(close_timeout, async {
            let mut guard = self.writer.lock().await;
            if let Some(mut writer) = guard.take() {
                if !already_closed {
                    let close_frame = CloseFrame { code: CloseCode::Normal, reason: "client_disconnect".into() };
                    let _ = writer.send(Message::Close(Some(close_frame))).await;
                    let _ = writer.close().await;
                }
            }
        })
        .await;
        Ok(())
    }
}

impl Drop for RoomWsClient {
    fn drop(&mut self) {
        let already_closed = self.closed.swap(true, Ordering::SeqCst);
        let writer = Arc::clone(&self.writer);
        let close_timeout = self.close_timeout;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::time::timeout(close_timeout, async move {
                    let mut guard = writer.lock().await;
                    if let Some(mut sink) = guard.take() {
                        if !already_closed {
                            let close_frame = CloseFrame { code: CloseCode::Normal, reason: "client_dropped".into() };
                            let _ = sink.send(Message::Close(Some(close_frame))).await;
                            let _ = sink.close().await;
                        }
                    }
                })
                .await;
            });
        } else if let Ok(mut guard) = self.writer.try_lock() {
            let _ = guard.take();
        }
    }
}

impl AgentRoomClient {
    /// Mint a single-use WebSocket ticket and connect [`RoomWsClient`] without passing API keys in the WS URL.
    pub async fn connect_ws(
        &self,
        room_id: &str,
        req: &WsTicketRequest,
        read_only: bool,
    ) -> Result<RoomWsClient, RoomError> {
        let expected_room = validate_segment(room_id, "room_id")?;
        let ticket_resp = self.mint_ws_ticket(&expected_room, req).await?;
        let validated_path = validate_ws_path(&ticket_resp.ws_path)?;
        let path_only = validated_path.split_once('?').map_or(validated_path.as_str(), |(l, _)| l);
        let raw_minted_room = path_only.split('/').nth(3).unwrap_or_default();
        let minted_room = decode_percent_segment_strict(raw_minted_room)?;
        if minted_room != expected_room {
            return Err(RoomError::Api {
                status: 502,
                code: "room_id_mismatch".to_owned(),
                message: format!("minted ws_path targets room `{minted_room}` (expected `{expected_room}`)"),
            });
        }
        let config = RoomWsConfig::from_ticket_response(self.base_url(), &ticket_resp).with_read_only(read_only);
        let client = RoomWsClient::connect(config).await?;
        if client.connected_info().room_id != expected_room {
            let actual = client.connected_info().room_id.clone();
            let _ = client.close().await;
            return Err(RoomError::Api {
                status: 502,
                code: "room_id_mismatch".to_owned(),
                message: format!("websocket connected to room `{actual}` (expected `{expected_room}`)"),
            });
        }
        Ok(client)
    }
}
