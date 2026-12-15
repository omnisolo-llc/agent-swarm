//! # agent-swarm-server
//!
//! Axum HTTP/Protobuf + JSON/SSE control plane for [`SwarmOrchestrator`]:
//!
//! | Method | Path | Description |
//! |---|---|---|
//! | `POST` | `/v1/tasks[?wait=true]` | Submit a task (202 + URLs, or 200 `TaskResult` when waiting) |
//! | `GET` | `/v1/tasks/{id}` | Task snapshot |
//! | `GET` | `/v1/tasks/{id}/events[?after_seq=N]` | Length-delimited Protobuf stream or SSE stream (`Last-Event-ID`) |
//! | `POST` | `/v1/tasks/{id}/cancel` | Cancel a task |
//! | `POST` | `/v1/sessions/{id}/cancel` | Cancel a session's in-flight turn |
//! | `GET` | `/v1/sessions/{id}/capsule` | Export a portable session capsule |
//! | `DELETE` | `/v1/sessions/{id}` | Close a session |
//! | `GET` | `/v1/pool/status` | Warm pool status |
//! | `GET` | `/v1/quota/status` | Credential pool + budget ledger |
//! | `GET` | `/metrics` | Prometheus metrics |
//! | `GET` | `/healthz` | Liveness (unauthenticated) |
//!
//! Every route except `/healthz` requires `Authorization: Bearer <token>`
//! when a token is configured. All `/v1/*` routes support binary Protobuf
//! (`Content-Type: application/x-protobuf` / `Accept: application/x-protobuf`)
//! alongside JSON compatibility, plus `POST /agent_swarm.v1.AgentSwarmService/*`
//! RPC routes.

pub mod config;
pub mod proto;
pub mod tiering_routes;

pub use proto::{PROTOBUF_CONTENT_TYPE, pb};

use agent_swarm_core::{SessionId, SwarmError, SwarmEvent, TaskId, TaskRequest};
use agent_swarm_orchestrator::SwarmOrchestrator;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use prost::Message as _;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;

/// Shared server state.
#[derive(Clone)]
pub struct AppState {
    /// Orchestrator.
    pub orchestrator: Arc<SwarmOrchestrator>,
    /// Bearer token (None disables auth; only allowed on loopback binds).
    pub token: Option<Arc<str>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").field("auth", &self.token.is_some()).finish()
    }
}

/// Wire encoding negotiated per request/response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    /// JSON (`application/json`).
    Json,
    /// Binary Protobuf (`application/x-protobuf`).
    Protobuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventsFormat {
    ProtobufStream,
    ProtobufSse,
    JsonSse,
}

/// Typed HTTP error response (supports JSON and binary Protobuf).
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: String,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self { status, code: code.into(), message: message.into() }
    }

    fn into_format_response(self, fmt: WireFormat) -> Response {
        match fmt {
            WireFormat::Json => {
                (self.status, Json(json!({ "error": { "code": self.code, "message": self.message } }))).into_response()
            }
            WireFormat::Protobuf => pb_response(self.status, &proto::api_error_to_pb(&self.code, &self.message)),
        }
    }
}

impl From<SwarmError> for ApiError {
    fn from(e: SwarmError) -> Self {
        let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&e.to_string());
        Self {
            status: StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code: e.code().into(),
            message: msg,
        }
    }
}

impl From<agent_swarm_orchestrator::task::TaskError> for ApiError {
    fn from(e: agent_swarm_orchestrator::task::TaskError) -> Self {
        let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&e.message);
        Self {
            status: StatusCode::from_u16(e.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code: e.code,
            message: msg,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.into_format_response(WireFormat::Json)
    }
}

struct NegotiatedError(WireFormat, ApiError);

impl IntoResponse for NegotiatedError {
    fn into_response(self) -> Response {
        self.1.into_format_response(self.0)
    }
}

type ApiResult<T> = Result<T, ApiError>;
type NegResult<T> = Result<T, NegotiatedError>;

fn media_type(raw: &str) -> &str {
    raw.split(';').next().map(str::trim).unwrap_or("")
}

fn is_protobuf_media(media: &str) -> bool {
    media.eq_ignore_ascii_case(PROTOBUF_CONTENT_TYPE) || media.eq_ignore_ascii_case("application/protobuf")
}

fn request_wire_format(headers: &HeaderMap) -> ApiResult<WireFormat> {
    let Some(raw) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return Ok(WireFormat::Json);
    };
    let media = media_type(raw);
    if is_protobuf_media(media) {
        return Ok(WireFormat::Protobuf);
    }
    if media.is_empty() || media.eq_ignore_ascii_case("application/json") || media.eq_ignore_ascii_case("text/plain") {
        return Ok(WireFormat::Json);
    }
    Err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED", format!("unsupported content-type `{media}`")))
}

fn accept_q(item: &str) -> f32 {
    for param in item.split(';').skip(1) {
        let param = param.trim();
        if let Some(val) = param.strip_prefix("q=").or_else(|| param.strip_prefix("Q=")) {
            if let Ok(q) = val.trim().parse::<f32>() {
                return q.clamp(0.0, 1.0);
            }
        }
    }
    1.0
}

fn response_wire_format(headers: &HeaderMap) -> WireFormat {
    let mut pb_best: Option<(f32, usize)> = None;
    let mut json_best: Option<(f32, usize)> = None;
    if let Some(raw) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        for (idx, item) in raw.split(',').enumerate() {
            let media = media_type(item);
            let q = accept_q(item);
            if q <= 0.0 {
                continue;
            }
            if is_protobuf_media(media) && pb_best.is_none_or(|(bq, _)| q > bq) {
                pb_best = Some((q, idx));
            } else if media.eq_ignore_ascii_case("application/json") && json_best.is_none_or(|(bq, _)| q > bq) {
                json_best = Some((q, idx));
            }
        }
    }
    match (pb_best, json_best) {
        (Some((pq, pi)), Some((jq, ji))) => {
            if pq > jq || (pq == jq && pi < ji) {
                WireFormat::Protobuf
            } else {
                WireFormat::Json
            }
        }
        (Some(_), None) => WireFormat::Protobuf,
        (None, Some(_)) => WireFormat::Json,
        (None, None) => request_wire_format(headers).unwrap_or(WireFormat::Json),
    }
}

fn events_wire_format(headers: &HeaderMap, query_format: Option<&str>) -> EventsFormat {
    if query_format.is_some_and(|f| f.eq_ignore_ascii_case("protobuf"))
        || headers
            .get("x-swarm-format")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("protobuf"))
    {
        return EventsFormat::ProtobufSse;
    }

    let mut pb_best: Option<(f32, usize)> = None;
    let mut sse_best: Option<(f32, usize)> = None;
    if let Some(raw) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        for (idx, item) in raw.split(',').enumerate() {
            let media = media_type(item);
            let q = accept_q(item);
            if q <= 0.0 {
                continue;
            }
            if is_protobuf_media(media) && pb_best.is_none_or(|(bq, _)| q > bq) {
                pb_best = Some((q, idx));
            } else if media.eq_ignore_ascii_case("text/event-stream") && sse_best.is_none_or(|(bq, _)| q > bq) {
                sse_best = Some((q, idx));
            }
        }
    }
    match (pb_best, sse_best) {
        (Some((pq, pi)), Some((sq, si))) if pq > sq || (pq == sq && pi < si) => EventsFormat::ProtobufStream,
        (Some(_), None) => EventsFormat::ProtobufStream,
        _ => EventsFormat::JsonSse,
    }
}

fn pb_response<M: prost::Message>(status: StatusCode, msg: &M) -> Response {
    (status, [(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE))], msg.encode_to_vec())
        .into_response()
}

fn decode_pb<M: prost::Message + Default>(body: &[u8], fmt: WireFormat, what: &str) -> Result<M, NegotiatedError> {
    M::decode(body).map_err(|e| {
        let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&format!("invalid {what}: {e}"));
        NegotiatedError(fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
    })
}

/// Validate a configured bearer token (rejects empty/whitespace-only,
/// leading/trailing whitespace padding, or ASCII control characters).
#[must_use]
pub fn is_valid_configured_token(token: &str) -> bool {
    !token.is_empty() && token.trim() == token && !token.bytes().any(|b| b.is_ascii_control())
}

/// Constant-time bearer token check (rejects control characters and pre-trim whitespace padding).
pub fn token_matches(expected: &str, header_value: Option<&HeaderValue>) -> bool {
    if !is_valid_configured_token(expected) {
        return false;
    }
    let Some(raw) = header_value.and_then(|v| v.to_str().ok()) else { return false };
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let Some(presented) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")) else { return false };
    let a = expected.as_bytes();
    let b = presented.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

async fn auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(expected) = &state.token {
        let mut hdrs = req.headers().get_all(header::AUTHORIZATION).iter();
        let first = hdrs.next();
        let has_duplicate = hdrs.next().is_some();
        if has_duplicate || !token_matches(expected, first) {
            let fmt = response_wire_format(req.headers());
            let mut resp = ApiError::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing or invalid bearer token")
                .into_format_response(fmt);
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return resp;
        }
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

/// Build the HTTP router.
pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/v1/tasks", post(submit_task))
        .route("/v1/tasks/{id}", get(get_task))
        .route("/v1/tasks/{id}/events", get(task_events))
        .route("/v1/tasks/{id}/trajectory", get(get_task_trajectory))
        .route("/v1/tasks/{id}/cancel", post(cancel_task))
        .route("/v1/sessions/{id}/cancel", post(cancel_session))
        .route("/v1/sessions/{id}/capsule", get(export_capsule))
        .route("/v1/sessions/{id}", axum::routing::delete(close_session))
        .route("/v1/pool/status", get(pool_status))
        .route("/v1/quota/status", get(quota_status))
        .route("/v1/models/tiers", get(tiering_routes::get_model_tiers))
        .route("/v1/models/select", post(tiering_routes::select_model))
        .route("/v1/models/plan-workflow", post(tiering_routes::plan_workflow))
        .route("/v1/models/buckets", post(tiering_routes::update_buckets))
        .route("/v1/quota/scheduler/tick", post(tiering_routes::scheduler_tick))
        .route("/v1/quota/scheduler/probe-result", post(tiering_routes::record_probe_result))
        .route("/agent_swarm.v1.AgentSwarmService/SubmitTask", post(rpc_submit_task))
        .route("/agent_swarm.v1.AgentSwarmService/GetTask", post(rpc_get_task))
        .route("/agent_swarm.v1.AgentSwarmService/StreamEvents", post(rpc_stream_events))
        .route("/agent_swarm.v1.AgentSwarmService/CancelTask", post(rpc_cancel_task))
        .route("/agent_swarm.v1.AgentSwarmService/CancelSession", post(rpc_cancel_session))
        .route("/agent_swarm.v1.AgentSwarmService/ExportCapsule", post(rpc_export_capsule))
        .route("/agent_swarm.v1.AgentSwarmService/CloseSession", post(rpc_close_session))
        .route("/agent_swarm.v1.AgentSwarmService/GetPoolStatus", post(rpc_get_pool_status))
        .route("/agent_swarm.v1.AgentSwarmService/GetQuotaStatus", post(rpc_get_quota_status))
        .route("/metrics", get(metrics))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(protected)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Refuse unsafe bind configurations (fail closed).
pub fn validate_bind(addr: &SocketAddr, token: Option<&str>, allow_remote: bool) -> Result<(), String> {
    let loopback = addr.ip().is_loopback();
    if !loopback && !allow_remote {
        return Err(format!("refusing to bind non-loopback address {addr} without --allow-remote"));
    }
    if !loopback && token.is_none_or(str::is_empty) {
        return Err(format!("refusing to bind non-loopback address {addr} without a bearer token"));
    }
    if let Some(t) = token.filter(|t| !t.is_empty()) {
        if !is_valid_configured_token(t) {
            return Err(
                "bearer token must not be whitespace-only, padded with whitespace, or contain control characters"
                    .into(),
            );
        }
        if t.len() < 16 {
            return Err("bearer token must be at least 16 characters".into());
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SubmitQuery {
    #[serde(default)]
    wait: bool,
}

async fn submit_task(
    State(state): State<AppState>,
    Query(q): Query<SubmitQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let resp_fmt = response_wire_format(&headers);
    let req_fmt = request_wire_format(&headers).map_err(|e| NegotiatedError(resp_fmt, e))?;
    let msg_hint = headers.get("x-protobuf-message").and_then(|v| v.to_str().ok()).unwrap_or("");

    if req_fmt == WireFormat::Protobuf && msg_hint.eq_ignore_ascii_case("SubmitTaskRequest") {
        let pb_req: pb::SubmitTaskRequest = decode_pb(&body, resp_fmt, "submit task request")?;
        let task_pb = pb_req.task.ok_or_else(|| {
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "missing task"))
        })?;
        let req = proto::task_request_from_pb(task_pb).map_err(|e| {
            let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&format!("invalid task request: {e}"));
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
        })?;
        let wait = pb_req.wait || q.wait;
        let handle = state.orchestrator.submit(req).map_err(|e| NegotiatedError(resp_fmt, e.into()))?;
        let id = handle.task_id.to_string();
        let result = if wait {
            Some(proto::task_result_to_pb(&handle.wait().await.map_err(|e| NegotiatedError(resp_fmt, e.into()))?))
        } else {
            None
        };
        let status = if wait { StatusCode::OK } else { StatusCode::ACCEPTED };
        return Ok(pb_response(
            status,
            &pb::SubmitTaskResponse {
                events_url: format!("/v1/tasks/{id}/events"),
                status_url: format!("/v1/tasks/{id}"),
                task_id: id,
                result,
            },
        ));
    }

    let req: TaskRequest = match req_fmt {
        WireFormat::Protobuf => {
            let pb_req: pb::TaskRequest = decode_pb(&body, resp_fmt, "task request")?;
            proto::task_request_from_pb(pb_req).map_err(|e| {
                let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&format!("invalid task request: {e}"));
                NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
            })?
        }
        WireFormat::Json => serde_json::from_slice(&body).map_err(|e| {
            let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&format!("invalid task request: {e}"));
            NegotiatedError(resp_fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
        })?,
    };

    let handle = state.orchestrator.submit(req).map_err(|e| NegotiatedError(resp_fmt, e.into()))?;
    if q.wait {
        let result = handle.wait().await.map_err(|e| NegotiatedError(resp_fmt, e.into()))?;
        return Ok(match resp_fmt {
            WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::task_result_to_pb(&result)),
            WireFormat::Json => (StatusCode::OK, Json(result)).into_response(),
        });
    }
    let id = handle.task_id.to_string();
    let events_url = format!("/v1/tasks/{id}/events");
    let status_url = format!("/v1/tasks/{id}");
    Ok(match resp_fmt {
        WireFormat::Protobuf => pb_response(
            StatusCode::ACCEPTED,
            &pb::SubmitTaskResponse { task_id: id, events_url, status_url, result: None },
        ),
        WireFormat::Json => (
            StatusCode::ACCEPTED,
            Json(json!({
                "task_id": id,
                "events_url": events_url,
                "status_url": status_url,
            })),
        )
            .into_response(),
    })
}

async fn get_task(State(state): State<AppState>, Path(id): Path<String>, headers: HeaderMap) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let snap = state.orchestrator.task(&TaskId::new(id.clone())).ok_or_else(|| {
        NegotiatedError(fmt, ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")))
    })?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::task_snapshot_to_pb(&snap)),
        WireFormat::Json => Json(snap).into_response(),
    })
}

async fn get_task_trajectory(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Response, ApiError> {
    let task_id = TaskId::new(id.clone());
    let snap = state
        .orchestrator
        .task(&task_id)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")))?;
    let replay = state.orchestrator.subscribe(&task_id, 0).map(|(events, _rx)| events).unwrap_or_default();
    let mut doc = agent_swarm_core::project_trajectory(
        &replay,
        snap.result.as_ref(),
        agent_swarm_core::TrajectoryProjectionOptions::default(),
    );
    if doc.task_id.is_empty() {
        doc.task_id = id;
    }
    if doc.session_id.is_none() {
        doc.session_id = snap.session_id.map(|s| s.as_str().to_owned());
    }
    Ok(Json(doc).into_response())
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after_seq: Option<u64>,
    #[serde(default)]
    format: Option<String>,
}

fn to_sse_json(ev: &SwarmEvent) -> Event {
    let kind = proto::event_type_label(&ev.kind);
    Event::default().id(ev.seq.to_string()).event(kind).data(serde_json::to_string(ev).unwrap_or_else(|_| "{}".into()))
}

fn to_sse_protobuf(ev: &SwarmEvent) -> Event {
    let kind = proto::event_type_label(&ev.kind);
    let encoded = BASE64.encode(proto::event_to_pb(ev).encode_to_vec());
    Event::default().id(ev.seq.to_string()).event(kind).data(encoded)
}

fn event_stream(
    orch: Arc<agent_swarm_orchestrator::SwarmOrchestrator>,
    task_id: TaskId,
    replay: Vec<SwarmEvent>,
    rx: broadcast::Receiver<SwarmEvent>,
    after: u64,
) -> impl Stream<Item = SwarmEvent> {
    let pending: std::collections::VecDeque<SwarmEvent> = replay.into_iter().filter(|e| e.seq > after).collect();
    stream::unfold(
        (orch, task_id, pending, rx, after, false),
        |(orch, task_id, mut pending, mut rx, mut last, mut done)| async move {
            loop {
                if let Some(ev) = pending.pop_front() {
                    if ev.seq <= last {
                        continue;
                    }
                    last = ev.seq;
                    if ev.kind.is_terminal() {
                        done = true;
                    }
                    return Some((ev, (orch, task_id, pending, rx, last, done)));
                }
                if done {
                    return None;
                }
                match rx.recv().await {
                    Ok(ev) if ev.seq <= last => {}
                    Ok(ev) => {
                        last = ev.seq;
                        let terminal = ev.kind.is_terminal();
                        return Some((ev, (orch, task_id, pending, rx, last, terminal)));
                    }
                    Err(broadcast::error::RecvError::Lagged(lagged_n)) => match orch.subscribe(&task_id, last) {
                        Some((missed, next_rx)) => {
                            let has_gap_marker = missed.first().is_some_and(|e| {
                                matches!(
                                    &e.kind,
                                    agent_swarm_core::SwarmEventKind::Log { level, message }
                                        if level == "warn" && message.starts_with("event_buffer_gap:")
                                )
                            });
                            if !has_gap_marker && missed.first().is_some_and(|e| e.seq > last.saturating_add(1)) {
                                let skipped = missed[0].seq.saturating_sub(last.saturating_add(1));
                                pending.push_back(SwarmEvent {
                                    seq: last.saturating_add(1),
                                    task_id: task_id.clone(),
                                    session_id: missed[0].session_id.clone(),
                                    ts_ms: missed[0].ts_ms,
                                    kind: agent_swarm_core::SwarmEventKind::Log {
                                        level: "warn".into(),
                                        message: format!("event_buffer_gap: skipped {skipped} event(s)"),
                                    },
                                });
                            } else if missed.is_empty() && lagged_n > 0 {
                                pending.push_back(SwarmEvent {
                                    seq: last.saturating_add(1),
                                    task_id: task_id.clone(),
                                    session_id: None,
                                    ts_ms: agent_swarm_core::now_ms(),
                                    kind: agent_swarm_core::SwarmEventKind::Log {
                                        level: "warn".into(),
                                        message: format!("event_buffer_gap: skipped {lagged_n} event(s)"),
                                    },
                                });
                            }
                            let had_missed = !pending.is_empty() || missed.iter().any(|e| e.seq > last);
                            pending.extend(missed.into_iter().filter(|e| e.seq > last));
                            rx = next_rx;
                            if !had_missed && orch.task(&task_id).is_none_or(|s| s.state.is_terminal()) {
                                return None;
                            }
                        }
                        None => {
                            if lagged_n > 0 {
                                return Some((
                                    SwarmEvent {
                                        seq: last.saturating_add(1),
                                        task_id: task_id.clone(),
                                        session_id: None,
                                        ts_ms: agent_swarm_core::now_ms(),
                                        kind: agent_swarm_core::SwarmEventKind::Log {
                                            level: "warn".into(),
                                            message: format!("event_buffer_gap: skipped {lagged_n} event(s)"),
                                        },
                                    },
                                    (orch, task_id, pending, rx, last.saturating_add(1), true),
                                ));
                            }
                            return None;
                        }
                    },
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    )
}

fn stream_task_events_response(
    state: &AppState,
    id: String,
    after: u64,
    ev_fmt: EventsFormat,
    err_fmt: WireFormat,
) -> NegResult<Response> {
    let task_id = TaskId::new(id.clone());
    let (replay, rx) = state.orchestrator.subscribe(&task_id, after).ok_or_else(|| {
        NegotiatedError(
            err_fmt,
            ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{id}` not found")),
        )
    })?;
    let orch = Arc::clone(&state.orchestrator);
    match ev_fmt {
        EventsFormat::JsonSse => {
            let s = event_stream(orch, task_id, replay, rx, after).map(|ev| Ok::<_, Infallible>(to_sse_json(&ev)));
            Ok(Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response())
        }
        EventsFormat::ProtobufSse => {
            let s = event_stream(orch, task_id, replay, rx, after).map(|ev| Ok::<_, Infallible>(to_sse_protobuf(&ev)));
            let mut resp = Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response();
            resp.headers_mut().insert("x-swarm-format", HeaderValue::from_static("protobuf"));
            Ok(resp)
        }
        EventsFormat::ProtobufStream => {
            let s = event_stream(orch, task_id, replay, rx, after).map(|ev| {
                let bytes = proto::event_to_pb(&ev).encode_length_delimited_to_vec();
                Ok::<Bytes, Infallible>(Bytes::from(bytes))
            });
            let mut resp = Response::new(Body::from_stream(s));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
            Ok(resp)
        }
    }
}

async fn task_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let last_event_id =
        headers.get("last-event-id").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    let after = q.after_seq.or(last_event_id).unwrap_or(0);
    let ev_fmt = events_wire_format(&headers, q.format.as_deref());
    let err_fmt = match ev_fmt {
        EventsFormat::ProtobufStream => WireFormat::Protobuf,
        EventsFormat::ProtobufSse | EventsFormat::JsonSse => response_wire_format(&headers),
    };
    stream_task_events_response(&state, id, after, ev_fmt, err_fmt)
}

async fn cancel_task(State(state): State<AppState>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let cancelled = state.orchestrator.cancel_task(&TaskId::new(id));
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }),
        WireFormat::Json => Json(json!({ "cancelled": cancelled })).into_response(),
    }
}

async fn cancel_session(State(state): State<AppState>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let cancelled = state.orchestrator.cancel_session(&SessionId::new(id.clone()));
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }),
        WireFormat::Json => Json(json!({ "session_id": id, "cancelled": cancelled })).into_response(),
    }
}

async fn export_capsule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let capsule =
        state.orchestrator.export_capsule(&SessionId::new(id)).await.map_err(|e| NegotiatedError(fmt, e.into()))?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::capsule_to_pb(&capsule)),
        WireFormat::Json => Json(capsule).into_response(),
    })
}

async fn close_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let closed =
        state.orchestrator.close_session(&SessionId::new(id)).await.map_err(|e| NegotiatedError(fmt, e.into()))?;
    Ok(match fmt {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &pb::CloseSessionResponse { closed }),
        WireFormat::Json => Json(json!({ "closed": closed })).into_response(),
    })
}

async fn pool_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let pool = state.orchestrator.pool_status();
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::pool_status_to_pb(&pool)),
        WireFormat::Json => Json(pool).into_response(),
    }
}

async fn quota_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let quota = state.orchestrator.quota_status();
    match response_wire_format(&headers) {
        WireFormat::Protobuf => pb_response(StatusCode::OK, &proto::quota_status_to_pb(&quota)),
        WireFormat::Json => Json(quota).into_response(),
    }
}

// ---------------------------------------------------------------------------
// AgentSwarmService RPC routes (/agent_swarm.v1.AgentSwarmService/*)
// ---------------------------------------------------------------------------

async fn rpc_submit_task(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::SubmitTaskRequest = decode_pb(&body, WireFormat::Protobuf, "SubmitTaskRequest")?;
    let task_pb = pb_req.task.ok_or_else(|| {
        NegotiatedError(WireFormat::Protobuf, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "missing task"))
    })?;
    let req = proto::task_request_from_pb(task_pb).map_err(|e| {
        let msg = agent_swarm_sandbox::LeakRedactor::default().redact(&format!("invalid task request: {e}"));
        NegotiatedError(WireFormat::Protobuf, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
    })?;
    let handle = state.orchestrator.submit(req).map_err(|e| NegotiatedError(WireFormat::Protobuf, e.into()))?;
    let id = handle.task_id.to_string();
    let result = if pb_req.wait {
        Some(proto::task_result_to_pb(
            &handle.wait().await.map_err(|e| NegotiatedError(WireFormat::Protobuf, e.into()))?,
        ))
    } else {
        None
    };
    Ok(pb_response(
        StatusCode::OK,
        &pb::SubmitTaskResponse {
            events_url: format!("/v1/tasks/{id}/events"),
            status_url: format!("/v1/tasks/{id}"),
            task_id: id,
            result,
        },
    ))
}

async fn rpc_get_task(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::GetTaskRequest = decode_pb(&body, WireFormat::Protobuf, "GetTaskRequest")?;
    let snap = state.orchestrator.task(&TaskId::new(pb_req.task_id.clone())).ok_or_else(|| {
        NegotiatedError(
            WireFormat::Protobuf,
            ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{}` not found", pb_req.task_id)),
        )
    })?;
    Ok(pb_response(StatusCode::OK, &proto::task_snapshot_to_pb(&snap)))
}

async fn rpc_stream_events(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::StreamEventsRequest = decode_pb(&body, WireFormat::Protobuf, "StreamEventsRequest")?;
    stream_task_events_response(
        &state,
        pb_req.task_id,
        pb_req.after_seq,
        EventsFormat::ProtobufStream,
        WireFormat::Protobuf,
    )
}

async fn rpc_cancel_task(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::CancelTaskRequest = decode_pb(&body, WireFormat::Protobuf, "CancelTaskRequest")?;
    let cancelled = state.orchestrator.cancel_task(&TaskId::new(pb_req.task_id));
    Ok(pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }))
}

async fn rpc_cancel_session(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::CancelSessionRequest = decode_pb(&body, WireFormat::Protobuf, "CancelSessionRequest")?;
    let cancelled = state.orchestrator.cancel_session(&SessionId::new(pb_req.session_id));
    Ok(pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }))
}

async fn rpc_export_capsule(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::ExportCapsuleRequest = decode_pb(&body, WireFormat::Protobuf, "ExportCapsuleRequest")?;
    let capsule = state
        .orchestrator
        .export_capsule(&SessionId::new(pb_req.session_id))
        .await
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, e.into()))?;
    Ok(pb_response(StatusCode::OK, &proto::capsule_to_pb(&capsule)))
}

async fn rpc_close_session(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let pb_req: pb::CloseSessionRequest = decode_pb(&body, WireFormat::Protobuf, "CloseSessionRequest")?;
    let closed = state
        .orchestrator
        .close_session(&SessionId::new(pb_req.session_id))
        .await
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, e.into()))?;
    Ok(pb_response(StatusCode::OK, &pb::CloseSessionResponse { closed }))
}

async fn rpc_get_pool_status(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let _req: pb::GetPoolStatusRequest = decode_pb(&body, WireFormat::Protobuf, "GetPoolStatusRequest")?;
    Ok(pb_response(StatusCode::OK, &proto::pool_status_to_pb(&state.orchestrator.pool_status())))
}

async fn rpc_get_quota_status(State(state): State<AppState>, body: axum::body::Bytes) -> NegResult<Response> {
    let _req: pb::GetQuotaStatusRequest = decode_pb(&body, WireFormat::Protobuf, "GetQuotaStatusRequest")?;
    Ok(pb_response(StatusCode::OK, &proto::quota_status_to_pb(&state.orchestrator.quota_status())))
}

async fn metrics(State(state): State<AppState>) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"))],
        state.orchestrator.render_metrics(),
    )
        .into_response()
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_validation_is_fail_closed() {
        let lo: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let any: SocketAddr = "0.0.0.0:7878".parse().unwrap();
        assert!(validate_bind(&lo, None, false).is_ok());
        assert!(validate_bind(&any, Some("0123456789abcdef"), false).is_err());
        assert!(validate_bind(&any, None, true).is_err());
        assert!(validate_bind(&any, Some("0123456789abcdef"), true).is_ok());
        assert!(validate_bind(&lo, Some("short"), false).is_err());
    }

    #[test]
    fn bearer_compare() {
        let ok = HeaderValue::from_static("Bearer 0123456789abcdef");
        let bad = HeaderValue::from_static("Bearer 0123456789abcdeX");
        assert!(token_matches("0123456789abcdef", Some(&ok)));
        assert!(!token_matches("0123456789abcdef", Some(&bad)));
        assert!(!token_matches("0123456789abcdef", None));
    }

    #[test]
    fn content_negotiation_handles_protobuf_and_json() {
        let mut h = HeaderMap::new();
        assert_eq!(response_wire_format(&h), WireFormat::Json);
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        assert_eq!(response_wire_format(&h), WireFormat::Protobuf);
        h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert_eq!(response_wire_format(&h), WireFormat::Json);
        h.insert(header::ACCEPT, HeaderValue::from_static("application/x-protobuf, application/json;q=0.8"));
        assert_eq!(response_wire_format(&h), WireFormat::Protobuf);
        assert_eq!(events_wire_format(&h, None), EventsFormat::ProtobufStream);

        let mut sse_h = HeaderMap::new();
        sse_h.insert(header::ACCEPT, HeaderValue::from_static("application/x-protobuf, text/event-stream;q=0.9"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::ProtobufStream);
        sse_h.insert(header::ACCEPT, HeaderValue::from_static("text/event-stream"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::JsonSse);
        sse_h.insert("x-swarm-format", HeaderValue::from_static("protobuf"));
        assert_eq!(events_wire_format(&sse_h, None), EventsFormat::ProtobufSse);
    }

    #[tokio::test]
    async fn event_stream_emits_gap_marker_when_broadcast_lags() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::DaemonConfig { state_dir: Some(dir.path().to_path_buf()), ..Default::default() };
        let orch = cfg.build().await.unwrap();
        let task_id = TaskId::new("tsk_lag_test");
        let (tx, rx) = tokio::sync::broadcast::channel::<SwarmEvent>(2);
        for seq in 1..=6u64 {
            let _ = tx.send(SwarmEvent {
                seq,
                task_id: task_id.clone(),
                session_id: None,
                ts_ms: seq,
                kind: agent_swarm_core::SwarmEventKind::Log { level: "info".into(), message: format!("m-{seq}") },
            });
        }
        drop(tx);
        let replay = vec![SwarmEvent {
            seq: 1,
            task_id: task_id.clone(),
            session_id: None,
            ts_ms: 1,
            kind: agent_swarm_core::SwarmEventKind::Log { level: "info".into(), message: "m-1".into() },
        }];
        let mut collected = Vec::new();
        let mut stream = std::pin::pin!(event_stream(Arc::clone(&orch), task_id, replay, rx, 0));
        while let Some(ev) = stream.next().await {
            collected.push(ev);
        }
        assert_eq!(collected.len(), 2, "expected initial replay plus lag gap marker: {collected:?}");
        assert!(matches!(
            &collected[1].kind,
            agent_swarm_core::SwarmEventKind::Log { level, message }
                if level == "warn" && message.starts_with("event_buffer_gap: skipped")
        ));
        orch.shutdown(Duration::from_secs(1)).await;
    }
}
