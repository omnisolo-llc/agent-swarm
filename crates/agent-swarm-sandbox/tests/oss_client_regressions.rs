//! Loopback HTTP and Unix-domain-socket regression tests covering the
//! `bollard`, `kube` + `k8s-openapi`, and `ipnet` sandbox client integrations.

use agent_swarm_core::{NetworkMode, ProcessSpec, SandboxSpec};
use agent_swarm_sandbox::SandboxProvider;
use agent_swarm_sandbox::docker::{DockerConfig, DockerProvider, DockerResetMode, DockerTransport};
use agent_swarm_sandbox::k8s::{K8sAgentSandboxProvider, K8sConfig, K8sSandboxMode, K8sTransport};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

type BoxBody = Full<Bytes>;

fn json_resp(status: StatusCode, val: Value) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(val.to_string())))
        .unwrap()
}

fn empty_resp(status: StatusCode) -> Response<BoxBody> {
    Response::builder().status(status).body(Full::new(Bytes::new())).unwrap()
}

fn docker_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&[stream_type, 0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Default)]
struct DockerLoopbackState {
    requests: Vec<String>,
    containers: HashMap<String, Value>,
    start_status: Option<StatusCode>,
    exec_exit_code: i64,
    next_delete_404: bool,
    fail_exec_create_with: Option<String>,
    exec_create_delay_ms: u64,
}

async fn handle_docker_req(
    st: Arc<Mutex<DockerLoopbackState>>,
    req: Request<Incoming>,
) -> std::result::Result<Response<BoxBody>, std::convert::Infallible> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let wants_upgrade =
        req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("tcp"));
    st.lock().unwrap().requests.push(if query.is_empty() {
        format!("{method} {path}")
    } else {
        format!("{method} {path}?{query}")
    });

    let resp = match (method.as_str(), path.as_str()) {
        ("POST", "/v1.45/containers/create") => {
            let raw = req.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&raw).unwrap();
            st.lock().unwrap().containers.insert("cid-1".into(), body);
            json_resp(StatusCode::CREATED, json!({ "Id": "cid-1", "Warnings": [] }))
        }
        ("POST", "/v1.45/containers/cid-1/start") => {
            let code = st.lock().unwrap().start_status.take().unwrap_or(StatusCode::NO_CONTENT);
            empty_resp(code)
        }
        ("POST", "/v1.45/containers/cid-1/pause")
        | ("POST", "/v1.45/containers/cid-1/unpause")
        | ("POST", "/v1.45/containers/cid-1/restart") => empty_resp(StatusCode::NO_CONTENT),
        ("DELETE", "/v1.45/containers/cid-1") => {
            let mut g = st.lock().unwrap();
            if g.next_delete_404 {
                g.next_delete_404 = false;
                json_resp(StatusCode::NOT_FOUND, json!({ "message": "No such container" }))
            } else {
                g.containers.remove("cid-1");
                empty_resp(StatusCode::NO_CONTENT)
            }
        }
        ("GET", "/v1.45/containers/json") => {
            let rows: Vec<Value> = st
                .lock()
                .unwrap()
                .containers
                .iter()
                .map(|(id, body)| json!({ "Id": id, "Labels": body["Labels"] }))
                .collect();
            json_resp(StatusCode::OK, Value::Array(rows))
        }
        ("POST", "/v1.45/containers/cid-1/exec") => {
            let (fail_msg, delay_ms) = {
                let mut g = st.lock().unwrap();
                (g.fail_exec_create_with.take(), g.exec_create_delay_ms)
            };
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if let Some(msg) = fail_msg {
                json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "message": msg }))
            } else {
                json_resp(StatusCode::CREATED, json!({ "Id": "exec-1" }))
            }
        }
        ("POST", "/v1.45/exec/exec-1/start") => {
            let mut framed = docker_frame(1, b"out-line\n");
            framed.extend_from_slice(&docker_frame(2, b"err-line\n"));
            if wants_upgrade {
                let on_upgrade = hyper::upgrade::on(req);
                tokio::spawn(async move {
                    if let Ok(upgraded) = on_upgrade.await {
                        let mut io = TokioIo::new(upgraded);
                        let _ = io.write_all(&framed).await;
                        let _ = io.shutdown().await;
                    }
                });
                Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header("connection", "Upgrade")
                    .header("upgrade", "tcp")
                    .header("content-type", "application/vnd.docker.multiplexed-stream")
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                empty_resp(StatusCode::BAD_REQUEST)
            }
        }
        ("GET", "/v1.45/exec/exec-1/json") => {
            let code = st.lock().unwrap().exec_exit_code;
            json_resp(StatusCode::OK, json!({ "Running": false, "ExitCode": code }))
        }
        _ => json_resp(StatusCode::NOT_FOUND, json!({ "message": format!("unhandled {method} {path}") })),
    };
    Ok(resp)
}

fn serve_http1_conn<S>(stream: S, st: Arc<Mutex<DockerLoopbackState>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service_fn(move |r| handle_docker_req(Arc::clone(&st), r)))
            .with_upgrades()
            .await;
    });
}

#[tokio::test]
async fn docker_bollard_supports_unix_socket_demux_lifecycle_and_validation() {
    let dir = tempfile::Builder::new().prefix("bollard-uds").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let sock = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let st = Arc::new(Mutex::new(DockerLoopbackState {
        start_status: Some(StatusCode::NOT_MODIFIED),
        exec_exit_code: 7,
        ..Default::default()
    }));
    let st_bg = Arc::clone(&st);
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            serve_http1_conn(stream, Arc::clone(&st_bg));
        }
    });

    let mut cfg = DockerConfig::on_demand(format!("unix://{}", sock.display()), "agent-llm-net");
    cfg.reset_mode = DockerResetMode::Restart;
    let p = DockerProvider::new(cfg);

    // 304 AlreadyStarted is treated as success.
    let h = p.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.unwrap();
    assert_eq!(h.native_id.as_deref(), Some("cid-1"));

    // Multiplexed stdout/stderr demux + non-zero exit code propagation via bollard.
    let out = p.exec(&h, ProcessSpec::new("/bin/sh"), Duration::from_secs(5)).await.unwrap();
    assert_eq!(out.exit_code, 7);
    assert_eq!(out.stdout, "out-line\n");
    assert_eq!(out.stderr, "err-line\n");

    // Secrets echoed by Docker API errors are redacted.
    let canary = "sk-canary-bollard-secret-987654";
    st.lock().unwrap().fail_exec_create_with = Some(format!("boom {canary}"));
    let err =
        p.exec(&h, ProcessSpec::new("env").env("OPENAI_API_KEY", canary), Duration::from_secs(5)).await.unwrap_err();
    assert!(!err.to_string().contains(canary), "secret leaked in error: {err}");

    p.pause(&h).await.unwrap();
    p.resume(&h).await.unwrap();
    p.reset_slot(&h).await.unwrap();
    p.destroy(&h).await.unwrap();

    // Exec timeout > cli_timeout_ms (e.g. 2500ms exec with 100ms cli_timeout_ms -> 1s client_timeout) must NOT abort at 1s.
    let mut slow_cfg = DockerConfig::on_demand(format!("unix://{}", sock.display()), "agent-llm-net");
    slow_cfg.cli_timeout_ms = 100;
    let slow_p = DockerProvider::new(slow_cfg);
    st.lock().unwrap().exec_create_delay_ms = 1200;
    let slow_out = slow_p.exec(&h, ProcessSpec::new("/bin/sh"), Duration::from_millis(2500)).await.unwrap();
    assert_eq!(slow_out.exit_code, 7);
    st.lock().unwrap().exec_create_delay_ms = 0;

    // Idempotent 404 destroy.
    st.lock().unwrap().next_delete_404 = true;
    p.destroy(&h).await.unwrap();

    let reqs = st.lock().unwrap().requests.clone();
    assert!(reqs.iter().any(|r| r == "POST /v1.45/containers/cid-1/pause"));
    assert!(reqs.iter().any(|r| r == "POST /v1.45/containers/cid-1/unpause"));
    assert!(reqs.iter().any(|r| r.starts_with("POST /v1.45/containers/cid-1/restart")));

    // Invalid endpoint schemes, base paths, and malformed API versions fail closed.
    for (ep, ver) in [
        ("https://docker.example.com:2376", "v1.45"),
        ("http://127.0.0.1:2375/subpath", "v1.45"),
        ("unix://", "v1.45"),
        (&format!("unix://{}", sock.display()), "not-a-version"),
    ] {
        let mut bad = DockerConfig::on_demand(ep, "agent-llm-net");
        bad.transport = DockerTransport::EngineApi { endpoint: Some(ep.into()), api_version: ver.into() };
        let bp = DockerProvider::new(bad);
        assert!(bp.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.is_err());
    }

    srv.abort();
}

#[derive(Default)]
struct K8sLoopbackState {
    auth_headers: Vec<Option<String>>,
    requests: Vec<String>,
    objects: HashMap<String, Value>,
    np_conflict_once: bool,
    claim_polls: usize,
    fail_exec_with: Option<String>,
    exec_delay_ms: u64,
}

async fn handle_k8s_req(
    st: Arc<Mutex<K8sLoopbackState>>,
    req: Request<Incoming>,
) -> std::result::Result<Response<BoxBody>, std::convert::Infallible> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned);
    {
        let mut g = st.lock().unwrap();
        g.auth_headers.push(auth);
        g.requests.push(if query.is_empty() { format!("{method} {path}") } else { format!("{method} {path}?{query}") });
    }
    let raw = req.into_body().collect().await.unwrap().to_bytes();

    // Strip optional `/k8s-proxy` base path so we verify kube BaseUriLayer does not double-prefix.
    let norm = path.strip_prefix("/k8s-proxy").unwrap_or(&path);
    let resp = match (method.as_str(), norm) {
        ("POST", "/apis/networking.k8s.io/v1/namespaces/sbx/networkpolicies") => {
            let doc: Value = serde_json::from_slice(&raw).unwrap();
            let mut g = st.lock().unwrap();
            if let Some(name) = doc.pointer("/metadata/name").and_then(Value::as_str) {
                g.objects.insert(format!("np:{name}"), doc.clone());
            }
            if g.np_conflict_once {
                g.np_conflict_once = false;
                json_resp(
                    StatusCode::CONFLICT,
                    json!({ "status": "Failure", "reason": "AlreadyExists", "code": 409, "message": "exists" }),
                )
            } else {
                json_resp(StatusCode::CREATED, doc)
            }
        }
        ("GET", p) if p.starts_with("/apis/networking.k8s.io/v1/namespaces/sbx/networkpolicies/") => {
            let name = p.trim_start_matches("/apis/networking.k8s.io/v1/namespaces/sbx/networkpolicies/");
            if let Some(doc) = st.lock().unwrap().objects.get(&format!("np:{name}")).cloned() {
                json_resp(StatusCode::OK, doc)
            } else {
                json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "status": "Failure", "reason": "NotFound", "code": 404, "message": "gone" }),
                )
            }
        }
        ("DELETE", p) if p.starts_with("/apis/networking.k8s.io/v1/namespaces/sbx/networkpolicies/") => json_resp(
            StatusCode::NOT_FOUND,
            json!({ "status": "Failure", "reason": "NotFound", "code": 404, "message": "gone" }),
        ),
        ("POST", "/apis/agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxes") => {
            let mut doc: Value = serde_json::from_slice(&raw).unwrap();
            doc["status"] = json!({ "phase": "Running", "conditions": [{ "type": "Ready", "status": "True" }] });
            st.lock().unwrap().objects.insert(doc["metadata"]["name"].as_str().unwrap().into(), doc.clone());
            json_resp(StatusCode::CREATED, doc)
        }
        ("GET", "/apis/agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxes/sbx-crd") => {
            let doc = st.lock().unwrap().objects.get("sbx-crd").cloned().unwrap();
            json_resp(StatusCode::OK, doc)
        }
        ("GET", "/apis/agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxes") => {
            let items: Vec<Value> = st.lock().unwrap().objects.values().cloned().collect();
            json_resp(
                StatusCode::OK,
                json!({ "apiVersion": "agents.x-k8s.io/v1alpha1", "kind": "SandboxList", "items": items }),
            )
        }
        ("DELETE", "/apis/agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxes/sbx-crd") => {
            st.lock().unwrap().objects.remove("sbx-crd");
            json_resp(StatusCode::OK, json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" }))
        }
        ("POST", "/apis/extensions.agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxclaims") => {
            let doc: Value = serde_json::from_slice(&raw).unwrap();
            json_resp(StatusCode::CREATED, doc)
        }
        ("GET", "/apis/extensions.agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxclaims/claim-1") => {
            let mut g = st.lock().unwrap();
            g.claim_polls += 1;
            let body = if g.claim_polls == 1 {
                json!({ "apiVersion": "extensions.agents.x-k8s.io/v1alpha1", "kind": "SandboxClaim", "metadata": { "name": "claim-1" }, "status": {} })
            } else {
                json!({ "apiVersion": "extensions.agents.x-k8s.io/v1alpha1", "kind": "SandboxClaim", "metadata": { "name": "claim-1" }, "status": { "sandbox": { "name": "bound-pod-1" } } })
            };
            json_resp(StatusCode::OK, body)
        }
        ("GET", "/api/v1/namespaces/sbx/pods/bound-pod-1") => json_resp(
            StatusCode::OK,
            json!({ "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "bound-pod-1" }, "status": { "phase": "Running", "conditions": [{ "type": "Ready", "status": "True" }] } }),
        ),
        ("POST", "/api/v1/namespaces/sbx/pods/bound-pod-1/exec") => {
            let (fail_msg, delay_ms) = {
                let mut g = st.lock().unwrap();
                (g.fail_exec_with.take(), g.exec_delay_ms)
            };
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if let Some(msg) = fail_msg {
                json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": "Failure", "code": 500, "message": msg }),
                )
            } else {
                json_resp(StatusCode::OK, json!({ "exit_code": 0, "stdout": "ok", "stderr": "" }))
            }
        }
        ("DELETE", "/api/v1/namespaces/sbx/pods/fail-del-pod") => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "apiVersion": "v1", "kind": "Status", "status": "Failure", "code": 500, "message": "delete error" }),
        ),
        ("DELETE", "/apis/extensions.agents.x-k8s.io/v1alpha1/namespaces/sbx/sandboxclaims/claim-1") => {
            json_resp(StatusCode::OK, json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" }))
        }
        _ => json_resp(
            StatusCode::NOT_FOUND,
            json!({ "status": "Failure", "code": 404, "message": format!("unhandled {method} {norm}") }),
        ),
    };
    Ok(resp)
}

#[tokio::test]
async fn k8s_kube_client_handles_crds_claims_bearer_redaction_and_base_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::new(Mutex::new(K8sLoopbackState { np_conflict_once: true, ..Default::default() }));
    let st_bg = Arc::clone(&st);
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st_c = Arc::clone(&st_bg);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(move |r| handle_k8s_req(Arc::clone(&st_c), r)))
                    .await;
            });
        }
    });

    let env_key = "AGENT_SWARM_TEST_K8S_BEARER_CANARY";
    let bearer_canary = "k8s-bearer-canary-token-778899";
    // SAFETY: unique test-only env var name not read by other tests.
    unsafe { std::env::set_var(env_key, bearer_canary) };

    let mut cfg = K8sConfig::on_demand_pods(format!("http://{addr}/k8s-proxy"), "sbx");
    cfg.transport = K8sTransport::HttpApi {
        api_server: format!("http://{addr}/k8s-proxy"),
        bearer_token_env: Some(env_key.into()),
        exec_wrapper: None,
    };
    let pod_provider = K8sAgentSandboxProvider::new(cfg.clone());
    cfg.mode = K8sSandboxMode::Direct;
    let direct = K8sAgentSandboxProvider::new(cfg.clone());

    // Direct CRD create ignores 409 NetworkPolicy conflict; destroy ignores 404 NetworkPolicy delete.
    let h = direct
        .create(&SandboxSpec {
            sandbox_id: Some("sbx-crd".into()),
            network: NetworkMode::None,
            ..SandboxSpec::default()
        })
        .await
        .unwrap();
    assert_eq!(h.native_id.as_deref(), Some("sbx-crd"));
    assert_eq!(direct.reap_orphans().await.unwrap(), 0);
    direct.destroy(&h).await.unwrap();

    // Claim mode polls until bound, waits for Pod readiness, executes with base_path intact, and redacts bearer token on error.
    cfg.mode = K8sSandboxMode::Claim { template: "coder".into() };
    let mut slow_cfg = cfg.clone();
    slow_cfg.cli_timeout_ms = 100;
    let slow_claimer = K8sAgentSandboxProvider::new(slow_cfg);
    let claimer = K8sAgentSandboxProvider::new(cfg);
    let hc = claimer
        .create(&SandboxSpec {
            sandbox_id: Some("claim-1".into()),
            network: NetworkMode::None,
            ..SandboxSpec::default()
        })
        .await
        .unwrap();
    assert_eq!(hc.native_id.as_deref(), Some("bound-pod-1"));
    let ex = claimer.exec(&hc, ProcessSpec::new("true"), Duration::from_secs(5)).await.unwrap();
    assert_eq!(ex.stdout, "ok");

    // Exec timeout > cli_timeout_ms (2000ms exec with 100ms cli_timeout_ms) must NOT be cut off by connector read_timeout.
    st.lock().unwrap().exec_delay_ms = 300;
    let slow_ex = slow_claimer.exec(&hc, ProcessSpec::new("true"), Duration::from_millis(2000)).await.unwrap();
    assert_eq!(slow_ex.stdout, "ok");
    st.lock().unwrap().exec_delay_ms = 0;

    st.lock().unwrap().fail_exec_with = Some(format!("rejected token {bearer_canary}"));
    let err = claimer.exec(&hc, ProcessSpec::new("true"), Duration::from_secs(5)).await.unwrap_err();
    assert!(!err.to_string().contains(bearer_canary), "bearer token leaked: {err}");
    claimer.destroy(&hc).await.unwrap();

    // Failing Pod DELETE must still attempt NetworkPolicy DELETE (no leaked egress policy).
    let mut bad_handle = h.clone();
    bad_handle.id = "fail-del-pod".into();
    bad_handle.native_id = Some("fail-del-pod".into());
    assert!(pod_provider.destroy(&bad_handle).await.is_err());

    let g = st.lock().unwrap();
    assert!(g.auth_headers.iter().all(|h| h.as_deref() == Some(&format!("Bearer {bearer_canary}"))));
    assert!(g.requests.iter().any(|r| r == "POST /k8s-proxy/api/v1/namespaces/sbx/pods/bound-pod-1/exec"));
    assert!(
        g.requests
            .iter()
            .any(|r| r
                == "DELETE /k8s-proxy/apis/networking.k8s.io/v1/namespaces/sbx/networkpolicies/fail-del-pod-egress")
    );
    assert!(g.requests.iter().all(|r| !r.contains("/k8s-proxy/k8s-proxy")));
    assert!(g.requests.iter().any(|r| r.contains("labelSelector=")));
    assert_eq!(g.claim_polls, 2);
    drop(g);

    // SAFETY: clean up unique test-only env var.
    unsafe { std::env::remove_var(env_key) };
    srv.abort();
}
