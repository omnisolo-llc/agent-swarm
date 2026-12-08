//! SSRF-hardened Protobuf HTTP client for `agent-swarmd`.
//!
//! Speaks binary Protobuf (`application/x-protobuf`) against
//! `/agent_swarm.v1.AgentSwarmService/*` RPC routes and JSON against `/healthz`,
//! enforces bounded response body reads, and fails closed against SSRF targets
//! (cloud metadata endpoints, unspecified/multicast IPs, embedded credentials,
//! and by default public internet hosts).

use agent_swarm_core::{SessionCapsule, SessionId, TaskId, TaskRequest, TaskResult};
use agent_swarm_proto::{
    PROTOBUF_CONTENT_TYPE, capsule_from_pb, pb, rpc_paths, task_request_to_pb, task_result_from_pb,
};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use prost::Message as _;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default per-request HTTP timeout (60s).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Default poll interval used by [`AgentSwarmClient::await_task_completion`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Maximum HTTP response payload accepted from the daemon (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by [`validate_swarm_endpoint`] and [`AgentSwarmClient`].
#[derive(Debug, Error)]
pub enum SwarmClientError {
    /// Endpoint failed syntax or SSRF policy validation.
    #[error("invalid swarm endpoint: {0}")]
    InvalidEndpoint(String),
    /// Network or HTTP transport failure.
    #[error("swarm transport error: {0}")]
    Transport(String),
    /// Server returned a non-2xx HTTP status.
    #[error("swarm HTTP {status} ({code}): {message}")]
    HttpStatus { status: u16, code: String, message: String },
    /// Failed to decode Protobuf or JSON response body.
    #[error("swarm response decode error: {0}")]
    Decode(String),
    /// Request or task wait timed out.
    #[error("swarm operation timed out after {0:?}")]
    Timeout(Duration),
}

fn is_rfc1918_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn is_link_local_or_imds(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64..=127).contains(&o[1]) && o == [100, 100, 100, 200])
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_allowed_private_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if h == "localhost"
        || h.ends_with(".localhost")
        || h == "host.docker.internal"
        || h == "gateway.docker.internal"
        || h.ends_with(".internal")
        || h.ends_with(".local")
    {
        return true;
    }
    // Single-label container/compose service name (e.g. `agent-swarm`, `swarmd`).
    !h.contains('.') && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a daemon base URL against SSRF and URL-confusion attacks.
///
/// Always rejects:
/// - non-`http`/`https` schemes,
/// - embedded `user:pass@` authority credentials,
/// - non-root paths, query strings, or fragments,
/// - unspecified (`0.0.0.0`, `::`), multicast, or link-local/IMDS (`169.254.0.0/16`, `fe80::/10`) IPs.
///
/// Unless `allow_public_hosts` is `true`, only loopback, RFC1918/ULA private
/// IPs, `localhost`, single-label container service names, `host.docker.internal`,
/// `*.internal`, and `*.local` are permitted.
pub fn validate_swarm_endpoint(raw: &str, allow_public_hosts: bool) -> Result<String, SwarmClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SwarmClientError::InvalidEndpoint("endpoint must not be empty".into()));
    }
    if trimmed.contains('#') {
        return Err(SwarmClientError::InvalidEndpoint("endpoint must not contain a URL fragment".into()));
    }
    let uri: Uri =
        trimmed.parse().map_err(|e| SwarmClientError::InvalidEndpoint(format!("malformed URI `{trimmed}`: {e}")))?;
    let scheme = uri.scheme_str().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URL scheme".into()))?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(SwarmClientError::InvalidEndpoint(format!(
            "unsupported scheme `{scheme}` (only http/https allowed)"
        )));
    }
    let authority = uri.authority().ok_or_else(|| SwarmClientError::InvalidEndpoint("missing URL host".into()))?;
    if authority.as_str().contains('@') {
        return Err(SwarmClientError::InvalidEndpoint(
            "embedded userinfo credentials in endpoint URL are forbidden".into(),
        ));
    }
    if uri.query().is_some() {
        return Err(SwarmClientError::InvalidEndpoint("endpoint URL must not contain a query string".into()));
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return Err(SwarmClientError::InvalidEndpoint(format!("endpoint URL must not contain a sub-path (`{path}`)")));
    }

    let raw_host = authority.host().trim_matches(['[', ']']);
    if raw_host.is_empty() {
        return Err(SwarmClientError::InvalidEndpoint("empty endpoint host".into()));
    }

    if let Ok(ip) = raw_host.parse::<IpAddr>() {
        let mapped_ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        if mapped_ip.is_unspecified() || mapped_ip.is_multicast() || is_link_local_or_imds(mapped_ip) {
            return Err(SwarmClientError::InvalidEndpoint(format!(
                "endpoint IP `{raw_host}` rejected by SSRF guard (unspecified/multicast/link-local/IMDS)"
            )));
        }
        if !allow_public_hosts {
            let private_ok = match mapped_ip {
                IpAddr::V4(v4) => v4.is_loopback() || is_rfc1918_v4(v4),
                IpAddr::V6(v6) => v6.is_loopback() || is_ula_v6(v6),
            };
            if !private_ok {
                return Err(SwarmClientError::InvalidEndpoint(format!(
                    "public IP `{raw_host}` rejected by fail-closed SSRF guard"
                )));
            }
        }
    } else if !allow_public_hosts && !is_allowed_private_hostname(raw_host) {
        return Err(SwarmClientError::InvalidEndpoint(format!(
            "endpoint host `{raw_host}` rejected by fail-closed SSRF guard (only loopback, private IPs, and internal/container hosts allowed)"
        )));
    }

    let port_suffix = authority.port_u16().map(|p| format!(":{p}")).unwrap_or_default();
    let host_formatted = if raw_host.contains(':') { format!("[{raw_host}]") } else { raw_host.to_ascii_lowercase() };
    Ok(format!("{}://{host_formatted}{port_suffix}", scheme.to_ascii_lowercase()))
}

/// Configuration for [`AgentSwarmClient`].
#[derive(Clone)]
pub struct SwarmClientConfig {
    /// Base daemon URL (e.g. `"http://127.0.0.1:7878"`).
    pub endpoint: String,
    /// Optional Bearer authentication token (redacted from `Debug`).
    pub bearer_token: Option<String>,
    /// Per-RPC HTTP timeout.
    pub request_timeout: Duration,
    /// Poll interval used by [`AgentSwarmClient::await_task_completion`].
    pub poll_interval: Duration,
    /// Explicitly allow public internet hosts (default: `false`, fail-closed).
    pub allow_public_hosts: bool,
}

impl fmt::Debug for SwarmClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmClientConfig")
            .field("endpoint", &self.endpoint)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "[REDACTED]"))
            .field("request_timeout", &self.request_timeout)
            .field("poll_interval", &self.poll_interval)
            .field("allow_public_hosts", &self.allow_public_hosts)
            .finish()
    }
}

impl SwarmClientConfig {
    /// Build a default fail-closed client configuration for `endpoint`.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            bearer_token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            allow_public_hosts: false,
        }
    }

    /// Attach a Bearer token.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_owned();
        self.bearer_token = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Override per-request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Override task polling interval.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(10));
        self
    }
}

/// Parsed response from `GET /healthz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthzResponse {
    /// Liveness status string (typically `"ok"`).
    pub status: String,
    /// Server crate version, if reported.
    pub version: Option<String>,
}

/// Async Protobuf RPC client for `agent-swarmd`.
#[derive(Clone)]
pub struct AgentSwarmClient {
    endpoint: String,
    bearer_token: Option<String>,
    request_timeout: Duration,
    poll_interval: Duration,
    http: Client<HttpConnector, Full<Bytes>>,
}

impl fmt::Debug for AgentSwarmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSwarmClient")
            .field("endpoint", &self.endpoint)
            .field("auth", &self.bearer_token.is_some())
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl AgentSwarmClient {
    /// Validate `config` and construct a ready-to-use client.
    pub fn new(config: SwarmClientConfig) -> Result<Self, SwarmClientError> {
        let endpoint = validate_swarm_endpoint(&config.endpoint, config.allow_public_hosts)?;
        if endpoint.starts_with("https://") {
            return Err(SwarmClientError::InvalidEndpoint(
                "built-in client supports plain http:// on loopback/private links; terminate TLS at a local proxy"
                    .into(),
            ));
        }
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        let http = Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            endpoint,
            bearer_token: config.bearer_token,
            request_timeout: config.request_timeout,
            poll_interval: config.poll_interval,
            http,
        })
    }

    /// Normalized base endpoint URL.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Probe `GET /healthz`.
    pub async fn healthz(&self) -> Result<HealthzResponse, SwarmClientError> {
        let url = format!("{}/healthz", self.endpoint);
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|e| SwarmClientError::InvalidEndpoint(e.to_string()))?;

        let resp = tokio::time::timeout(self.request_timeout, self.http.request(req))
            .await
            .map_err(|_| SwarmClientError::Timeout(self.request_timeout))?
            .map_err(|e| SwarmClientError::Transport(e.to_string()))?;

        let status = resp.status();
        let body = read_limited_body(resp.into_body(), self.request_timeout).await?;
        if !status.is_success() {
            return Err(SwarmClientError::HttpStatus {
                status: status.as_u16(),
                code: "HEALTHZ_FAILED".into(),
                message: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        let val: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| SwarmClientError::Decode(e.to_string()))?;
        let status_str = val.get("status").and_then(|v| v.as_str()).unwrap_or("ok").to_owned();
        let version = val.get("version").and_then(|v| v.as_str()).map(ToOwned::to_owned);
        Ok(HealthzResponse { status: status_str, version })
    }

    /// Execute a unary Protobuf RPC against `rpc_path`.
    pub async fn call_rpc<Req, Resp>(&self, rpc_path: &str, request: &Req) -> Result<Resp, SwarmClientError>
    where
        Req: prost::Message,
        Resp: prost::Message + Default,
    {
        let url = format!("{}{}", self.endpoint, rpc_path);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&url)
            .header(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)
            .header(ACCEPT, PROTOBUF_CONTENT_TYPE);
        if let Some(ref token) = self.bearer_token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = builder
            .body(Full::new(Bytes::from(request.encode_to_vec())))
            .map_err(|e| SwarmClientError::InvalidEndpoint(e.to_string()))?;

        let resp = tokio::time::timeout(self.request_timeout, self.http.request(req))
            .await
            .map_err(|_| SwarmClientError::Timeout(self.request_timeout))?
            .map_err(|e| SwarmClientError::Transport(e.to_string()))?;

        let status = resp.status();
        let is_pb = resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|ct| {
            ct.to_ascii_lowercase().starts_with(PROTOBUF_CONTENT_TYPE)
                || ct.to_ascii_lowercase().starts_with("application/protobuf")
        });
        let raw = read_limited_body(resp.into_body(), self.request_timeout).await?;

        if !status.is_success() {
            if is_pb {
                if let Ok(api_err) = pb::ApiError::decode(raw.as_ref()) {
                    return Err(SwarmClientError::HttpStatus {
                        status: status.as_u16(),
                        code: api_err.code,
                        message: api_err.message,
                    });
                }
            }
            return Err(SwarmClientError::HttpStatus {
                status: status.as_u16(),
                code: "HTTP_ERROR".into(),
                message: String::from_utf8_lossy(&raw).into_owned(),
            });
        }

        Resp::decode(raw.as_ref()).map_err(|e| SwarmClientError::Decode(format!("{rpc_path}: {e}")))
    }

    /// Submit a [`TaskRequest`] (`wait = false` returns immediately; `wait = true` blocks on the server).
    pub async fn submit_task(
        &self,
        request: &TaskRequest,
        wait: bool,
    ) -> Result<pb::SubmitTaskResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::SUBMIT_TASK, &pb::SubmitTaskRequest { task: Some(task_request_to_pb(request)), wait })
            .await
    }

    /// Fetch the current status snapshot for `task_id`.
    pub async fn get_task(&self, task_id: &TaskId) -> Result<pb::TaskStatusResponse, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_TASK, &pb::GetTaskRequest { task_id: task_id.0.clone() }).await
    }

    /// Cancel a queued or running task.
    pub async fn cancel_task(&self, task_id: &TaskId) -> Result<bool, SwarmClientError> {
        let resp: pb::CancelResponse =
            self.call_rpc(rpc_paths::CANCEL_TASK, &pb::CancelTaskRequest { task_id: task_id.0.clone() }).await?;
        Ok(resp.cancelled)
    }

    /// Cancel the in-flight turn on a live session.
    pub async fn cancel_session(&self, session_id: &SessionId) -> Result<bool, SwarmClientError> {
        let resp: pb::CancelResponse = self
            .call_rpc(rpc_paths::CANCEL_SESSION, &pb::CancelSessionRequest { session_id: session_id.0.clone() })
            .await?;
        Ok(resp.cancelled)
    }

    /// Close a live session and release its warm slot.
    pub async fn close_session(&self, session_id: &SessionId) -> Result<bool, SwarmClientError> {
        let resp: pb::CloseSessionResponse = self
            .call_rpc(rpc_paths::CLOSE_SESSION, &pb::CloseSessionRequest { session_id: session_id.0.clone() })
            .await?;
        Ok(resp.closed)
    }

    /// Export a portable [`SessionCapsule`] for `session_id`.
    pub async fn export_capsule(&self, session_id: &SessionId) -> Result<SessionCapsule, SwarmClientError> {
        let pb_cap: pb::SessionCapsule = self
            .call_rpc(rpc_paths::EXPORT_CAPSULE, &pb::ExportCapsuleRequest { session_id: session_id.0.clone() })
            .await?;
        capsule_from_pb(pb_cap).map_err(SwarmClientError::Decode)
    }

    /// Query the daemon's warm pool status.
    pub async fn get_pool_status(&self) -> Result<pb::PoolStatus, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_POOL_STATUS, &pb::GetPoolStatusRequest {}).await
    }

    /// Query the daemon's credential pool and budget ledger status.
    pub async fn get_quota_status(&self) -> Result<pb::QuotaStatus, SwarmClientError> {
        self.call_rpc(rpc_paths::GET_QUOTA_STATUS, &pb::GetQuotaStatusRequest {}).await
    }

    /// Poll [`Self::get_task`] until `task_id` reaches a terminal state or `overall_timeout` elapses.
    pub async fn await_task_completion(
        &self,
        task_id: &TaskId,
        overall_timeout: Duration,
    ) -> Result<TaskResult, SwarmClientError> {
        let deadline = Instant::now() + overall_timeout;
        loop {
            let snap = self.get_task(task_id).await?;
            let state = pb::TaskState::try_from(snap.state).unwrap_or(pb::TaskState::Unspecified);
            match state {
                pb::TaskState::Completed => {
                    let pb_res =
                        snap.result.ok_or_else(|| SwarmClientError::Decode("completed task missing result".into()))?;
                    return task_result_from_pb(pb_res).map_err(SwarmClientError::Decode);
                }
                pb::TaskState::Failed | pb::TaskState::Cancelled => {
                    if let Some(err) = snap.error {
                        return Err(SwarmClientError::HttpStatus { status: 500, code: err.code, message: err.message });
                    }
                    if let Some(pb_res) = snap.result {
                        return task_result_from_pb(pb_res).map_err(SwarmClientError::Decode);
                    }
                    return Err(SwarmClientError::HttpStatus {
                        status: 500,
                        code: format!("{state:?}"),
                        message: "task ended without error details".into(),
                    });
                }
                pb::TaskState::Queued | pb::TaskState::Running | pb::TaskState::Unspecified => {
                    if Instant::now() >= deadline {
                        return Err(SwarmClientError::Timeout(overall_timeout));
                    }
                    tokio::time::sleep(self.poll_interval).await;
                }
            }
        }
    }
}

async fn read_limited_body(body: hyper::body::Incoming, timeout: Duration) -> Result<Bytes, SwarmClientError> {
    let limited = Limited::new(body, MAX_RESPONSE_BYTES);
    let collected = tokio::time::timeout(timeout, limited.collect())
        .await
        .map_err(|_| SwarmClientError::Timeout(timeout))?
        .map_err(|e| SwarmClientError::Transport(format!("response body read failed: {e}")))?;
    Ok(collected.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::{HarnessKind, SandboxTier, SessionPolicy};
    use agent_swarm_harnesses::HarnessRegistry;
    use agent_swarm_harnesses::custom::CustomCliDriver;
    use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
    use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
    use agent_swarm_server::{AppState, router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_guard_rejects_imds_public_and_credentials_but_allows_private_and_compose() {
        assert_eq!(validate_swarm_endpoint("http://127.0.0.1:7878/", false).unwrap(), "http://127.0.0.1:7878");
        assert_eq!(validate_swarm_endpoint("http://agent-swarm:7878", false).unwrap(), "http://agent-swarm:7878");
        assert_eq!(validate_swarm_endpoint("http://10.0.0.12:7878", false).unwrap(), "http://10.0.0.12:7878");
        assert_eq!(
            validate_swarm_endpoint("http://host.docker.internal:7878", false).unwrap(),
            "http://host.docker.internal:7878"
        );
        assert!(validate_swarm_endpoint("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_swarm_endpoint("http://169.254.169.254:80", true).is_err());
        assert!(validate_swarm_endpoint("http://0.0.0.0:7878", true).is_err());
        assert!(validate_swarm_endpoint("http://8.8.8.8:7878", false).is_err());
        assert!(validate_swarm_endpoint("http://user:pass@127.0.0.1:7878", false).is_err());
        assert!(validate_swarm_endpoint("http://127.0.0.1:7878/extra", false).is_err());
        assert!(validate_swarm_endpoint("file:///etc/passwd", false).is_err());
    }

    #[tokio::test]
    async fn client_end_to_end_against_real_server() {
        let dir = tempfile::tempdir().unwrap();
        let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let kind = HarnessKind::Custom("mock".into());
        let cfg = OrchestratorConfig {
            warm_pools: vec![WarmPoolSpec {
                harness: kind.clone(),
                tier: SandboxTier::LocalProcess,
                min_warm: 1,
                max_slots: 2,
            }],
            ..OrchestratorConfig::default()
        };
        let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
        orch.warm_up().await.unwrap();

        let token = "canary-client-bearer-token-012345";
        let app = router(AppState { orchestrator: orch.clone(), token: Some(Arc::from(token)) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = AgentSwarmClient::new(
            SwarmClientConfig::new(format!("http://{addr}"))
                .with_bearer_token(token)
                .with_poll_interval(Duration::from_millis(20)),
        )
        .unwrap();

        let hz = client.healthz().await.unwrap();
        assert_eq!(hz.status, "ok");

        let pool = client.get_pool_status().await.unwrap();
        assert_eq!(pool.slots.len(), 1);

        let sub = client
            .submit_task(&TaskRequest::new(kind, "remember mango").with_policy(SessionPolicy::fresh_session()), false)
            .await
            .unwrap();
        let result = client.await_task_completion(&TaskId::new(sub.task_id), Duration::from_secs(10)).await.unwrap();
        assert_eq!(result.output, "stored");

        let cap = client.export_capsule(&result.session_id).await.unwrap();
        assert_eq!(cap.session_id, result.session_id);

        let quota = client.get_quota_status().await.unwrap();
        assert!(quota.auth_slots.is_empty());

        assert!(client.close_session(&result.session_id).await.unwrap());

        server_task.abort();
        orch.shutdown(Duration::from_secs(2)).await;
    }
}
