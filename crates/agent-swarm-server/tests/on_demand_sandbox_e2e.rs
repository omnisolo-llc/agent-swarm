//! Comprehensive end-to-end tests for on-demand hardened sandboxes:
//!
//! * **E2E 1** — Hardened local Docker / gVisor (`runsc`) on-demand spawning via
//!   a real loopback mock Docker Engine HTTP socket-proxy server + Protobuf RPCs:
//!   verifies `CapDrop: ["ALL"]`, `SecurityOpt: ["no-new-privileges:true"]`,
//!   `ReadonlyRootfs: true`, `Runtime: "runsc"`, pinned `agent-llm-net`,
//!   image allowlist rejection, host bind-mount rejection, internal/gateway env
//!   stripping, max-concurrent-container cap, TTL reaping, and guaranteed
//!   container removal on completion, failure, and mid-run cancellation.
//! * **E2E 2** — Hardened k3s / Kubernetes on-demand `v1/Pod` spawning via a
//!   real loopback mock Kubernetes API server + Protobuf RPCs: verifies
//!   dedicated namespace enforcement, `runtimeClassName: "gvisor"`,
//!   `automountServiceAccountToken: false`, `runAsNonRoot: true`,
//!   `capabilities.drop: ["ALL"]`, `readOnlyRootFilesystem: true`,
//!   `activeDeadlineSeconds`, zero sensitive backend env vars in Pod spec, image allowlist
//!   rejection, RBAC/CiliumNetworkPolicy manifest hygiene, and guaranteed Pod +
//!   NetworkPolicy cleanup on completion, readiness error, and TTL reaping.
//! * **E2E 3** — Host MicroVM (`Boxlite` CLI + `Firecracker` plan) supporting
//!   both `isolation_mode = shared_sandbox` (two concurrent sessions inside ONE
//!   warm MicroVM with distinct isolated `HOME`/`TMPDIR`/`workdir`, zero
//!   cross-contamination, and read-only skills access) and
//!   `isolation_mode = per_session_microvm` (two sessions boot distinct MicroVM
//!   IDs and destroy both on exit), plus fail-closed rejection when the MicroVM
//!   backend binary is missing or only a weaker tier exists (zero silent
//!   downgrade).
//! * **E2E 4** — `SentinelProxy` egress isolation + read-only endpoint guard +
//!   write-only AI secret redaction across Protobuf RPCs, length-delimited event
//!   streams, task snapshots, capsules, and error responses.

use agent_swarm_core::{
    HarnessKind, IsolationMode, NetworkMode, ProcessSpec, ReadOnlyMount, ResourceLimits, SandboxSpec, SandboxTier,
    SessionPolicy,
};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_orchestrator::{OrchestratorConfig, OrchestratorSentinelConfig, SwarmOrchestrator};
use agent_swarm_quota::{AuthPool, AuthSlot, PoolStrategy};
use agent_swarm_sandbox::redact::REDACTED;
use agent_swarm_sandbox::{
    BoxliteConfig, CommandTemplate, DockerConfig, DockerProvider, EnvPolicy, FirecrackerConfig,
    K8sAgentSandboxProvider, K8sConfig, K8sProxyTarget, K8sTransport, LocalProcessConfig, LocalProcessProvider,
    MicroVmBackendConfig, MicroVmConfig, MicroVmProvider, SandboxProvider, SentinelConfig, SentinelProxy,
};
use agent_swarm_server::{AppState, PROTOBUF_CONTENT_TYPE, pb, router};
use axum::extract::{Path as AxumPath, Query as AxumQuery, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use prost::Message as _;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "e2e-sandbox-token-0123456789";

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

async fn serve_router(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn rpc_submit(
    http: &reqwest::Client,
    base: &str,
    req: pb::TaskRequest,
    wait: bool,
) -> (reqwest::StatusCode, bytes::Bytes) {
    let body = pb::SubmitTaskRequest { task: Some(req), wait }.encode_to_vec();
    let resp = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/SubmitTask"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .header("accept", PROTOBUF_CONTENT_TYPE)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap();
    (status, bytes)
}

fn custom_harness(name: &str) -> pb::Harness {
    pb::Harness { kind: pb::HarnessKind::Custom as i32, custom_name: name.into() }
}

// ===========================================================================
// E2E 1: Hardened Local Docker On-Demand Spawning (Socket Proxy + gVisor)
// ===========================================================================

#[derive(Default)]
struct LoopbackDockerState {
    next_id: AtomicUsize,
    created: Mutex<Vec<(String, Value)>>,
    started: Mutex<Vec<String>>,
    removed: Mutex<Vec<String>>,
    live: Mutex<HashMap<String, Value>>,
    execs: Mutex<HashMap<String, (String, Value)>>,
    exec_records: Mutex<Vec<Value>>,
    fail_next_start: Mutex<bool>,
    fail_next_exec_inspect: Mutex<Option<u16>>,
}

async fn spawn_loopback_docker_proxy() -> (String, Arc<LoopbackDockerState>) {
    let state = Arc::new(LoopbackDockerState::default());

    async fn create_container(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumQuery(q): AxumQuery<HashMap<String, String>>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let n = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let name = q.get("name").cloned().unwrap_or_else(|| format!("ctr-{n}"));
        let cid = format!("cid_{n:04}_{name}");
        st.created.lock().unwrap().push((cid.clone(), body.clone()));
        st.live.lock().unwrap().insert(cid.clone(), body);
        (StatusCode::CREATED, Json(json!({ "Id": cid, "Warnings": [] })))
    }

    async fn start_container(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumPath(id): AxumPath<String>,
    ) -> (StatusCode, String) {
        let mut fail = st.fail_next_start.lock().unwrap();
        if *fail {
            *fail = false;
            return (StatusCode::INTERNAL_SERVER_ERROR, "simulated start failure".into());
        }
        st.started.lock().unwrap().push(id);
        (StatusCode::NO_CONTENT, String::new())
    }

    async fn create_exec(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumPath(id): AxumPath<String>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let n = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let eid = format!("exec_{n:04}");
        st.exec_records.lock().unwrap().push(body.clone());
        st.execs.lock().unwrap().insert(eid.clone(), (id, body));
        (StatusCode::CREATED, Json(json!({ "Id": eid })))
    }

    async fn start_exec(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumPath(eid): AxumPath<String>,
        req: axum::extract::Request,
    ) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        let env_list = st
            .execs
            .lock()
            .unwrap()
            .get(&eid)
            .and_then(|(_, b)| b.get("Env").and_then(Value::as_array))
            .cloned()
            .unwrap_or_default();
        let payload = format!("exec-ok envs={}", env_list.len());
        let mut framed = Vec::with_capacity(8 + payload.len());
        framed.extend_from_slice(&[1, 0, 0, 0]);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(payload.as_bytes());
        let wants_upgrade =
            req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("tcp"));
        if wants_upgrade {
            let on_upgrade = hyper::upgrade::on(req);
            tokio::spawn(async move {
                if let Ok(upgraded) = on_upgrade.await {
                    let mut io = hyper_util::rt::TokioIo::new(upgraded);
                    let _ = io.write_all(&framed).await;
                    let _ = io.shutdown().await;
                }
            });
            return axum::response::Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "tcp")
                .header("content-type", "application/vnd.docker.multiplexed-stream")
                .body(axum::body::Body::empty())
                .unwrap();
        }
        (StatusCode::OK, framed).into_response()
    }

    async fn inspect_exec(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumPath(_eid): AxumPath<String>,
    ) -> (StatusCode, Json<Value>) {
        let mut fail = st.fail_next_exec_inspect.lock().unwrap();
        if let Some(code) = fail.take() {
            if code == 200 {
                return (StatusCode::OK, Json(json!({ "Running": true, "ExitCode": null })));
            }
            return (
                StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(json!({ "message": "simulated inspect failure" })),
            );
        }
        (StatusCode::OK, Json(json!({ "Running": false, "ExitCode": 0 })))
    }

    async fn remove_container(
        State(st): State<Arc<LoopbackDockerState>>,
        AxumPath(id): AxumPath<String>,
    ) -> (StatusCode, String) {
        st.live.lock().unwrap().remove(&id);
        st.removed.lock().unwrap().push(id);
        (StatusCode::NO_CONTENT, String::new())
    }

    async fn list_containers(State(st): State<Arc<LoopbackDockerState>>) -> Json<Value> {
        let rows: Vec<Value> = st
            .live
            .lock()
            .unwrap()
            .iter()
            .map(|(cid, body)| {
                json!({
                    "Id": cid,
                    "Labels": body.get("Labels").cloned().unwrap_or_else(|| json!({}))
                })
            })
            .collect();
        Json(Value::Array(rows))
    }

    let app = Router::new()
        .route("/v1.45/containers/create", post(create_container))
        .route("/v1.45/containers/{id}/start", post(start_container))
        .route("/v1.45/containers/{id}/exec", post(create_exec))
        .route("/v1.45/exec/{eid}/start", post(start_exec))
        .route("/v1.45/exec/{eid}/json", get(inspect_exec))
        .route("/v1.45/containers/{id}", delete(remove_container))
        .route("/v1.45/containers/json", get(list_containers))
        .with_state(Arc::clone(&state));
    let url = serve_router(app).await;
    (url, state)
}

#[tokio::test]
async fn e2e_1_docker_on_demand_gvisor_guardrails_and_cleanup() {
    let (docker_url, docker_st) = spawn_loopback_docker_proxy().await;
    let dir = tempfile::Builder::new().prefix("e2e-docker").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    // Local exec wrapper simulating `docker exec` execution inside a container
    // directory so real SwarmOrchestrator tasks run end-to-end over Protobuf RPCs.
    let exec_script = write_executable(
        dir.path(),
        "mock-docker-exec.py",
        &format!(
            r#"#!/usr/bin/env python3
import os, pathlib, sys
cid = sys.argv[1]
cmd = sys.argv[2:]
root = pathlib.Path({root:?}) / cid
for d in ("home/agent", "tmp", "workspace"):
    (root / d).mkdir(parents=True, exist_ok=True)
def remap(val: str) -> str:
    for prefix in ("/home/agent", "/tmp", "/workspace"):
        if val == prefix or val.startswith(prefix + "/"):
            return str(root) + val
    if "=" in val:
        k, v = val.split("=", 1)
        if k in ("HOME", "TMPDIR", "TMP", "TEMP", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
            return f"{{k}}={{remap(v)}}"
    return val
env = dict(os.environ)
env["HOME"] = str(root / "home/agent")
env["TMPDIR"] = str(root / "tmp")
mapped = [cmd[0]] + [remap(a) for a in cmd[1:]]
os.chdir(root / "workspace")
os.execvpe(mapped[0], mapped, env)
"#,
            root = dir.path().join("containers").to_string_lossy().into_owned()
        ),
    );

    let mut cfg = DockerConfig::on_demand(&docker_url, "agent-llm-net")
        .with_gvisor()
        .with_allowed_images(["ghcr.io/omnisolo-llc/agent-*", "debian:stable-slim"]);
    cfg.max_concurrent_containers = Some(2);
    cfg.container_ttl_ms = Some(50);
    cfg.exec_wrapper = Some(CommandTemplate::new(&[exec_script.to_str().unwrap(), "{native_id}"]));
    let provider = Arc::new(DockerProvider::new(cfg));
    assert_eq!(provider.tier(), SandboxTier::Gvisor);

    // 1. Direct guardrail checks on DockerProvider:
    // (a) Untrusted image rejected fail-closed!
    let bad_img = SandboxSpec {
        image: Some("untrusted/attacker:latest".into()),
        network: NetworkMode::ProxyOnly { proxy_url: "http://127.0.0.1:3128".into() },
        ..SandboxSpec::default()
    };
    let err = provider.create(&bad_img).await.unwrap_err();
    assert_eq!(err.code(), "INVALID_REQUEST");
    assert!(docker_st.created.lock().unwrap().is_empty(), "untrusted image must never reach Docker daemon");

    // (b) Host networking rejected fail-closed!
    let bad_net = SandboxSpec { network: NetworkMode::Host, ..SandboxSpec::default() };
    assert_eq!(provider.create(&bad_net).await.unwrap_err().code(), "INVALID_REQUEST");

    // (c) Arbitrary host bind mount rejected fail-closed!
    let bad_mount = SandboxSpec {
        source_workspace: Some(PathBuf::from("/etc")),
        network: NetworkMode::None,
        ..SandboxSpec::default()
    };
    assert_eq!(provider.create(&bad_mount).await.unwrap_err().code(), "INVALID_REQUEST");

    // (c2) Dangerous network names (`container:*`, `bridge`) and empty/gid-0 users rejected fail-closed!
    for bad_net_name in ["container:docker-socket-proxy", "bridge", "service-router-net"] {
        let bad_p = DockerProvider::new(DockerConfig::on_demand(&docker_url, bad_net_name));
        let err = bad_p
            .create(&SandboxSpec {
                network: NetworkMode::ProxyOnly { proxy_url: "http://127.0.0.1:3128".into() },
                ..SandboxSpec::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "INVALID_REQUEST", "network `{bad_net_name}` must be rejected");
    }
    for bad_user in ["", "0:65534", "65534:0", "root:65534"] {
        let mut bad_cfg = DockerConfig::on_demand(&docker_url, "agent-llm-net");
        bad_cfg.user = bad_user.into();
        let bad_p = DockerProvider::new(bad_cfg);
        assert_eq!(
            bad_p
                .create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() })
                .await
                .unwrap_err()
                .code(),
            "INVALID_REQUEST",
            "user `{bad_user}` must be rejected"
        );
    }

    // Verify shipped docker-compose.on-demand.yml isolates agent-llm-net with internal: true!
    let compose_yaml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/docker-compose.on-demand.yml"),
    )
    .expect("deploy/docker-compose.on-demand.yml exists");
    assert!(compose_yaml.contains("agent-llm-net:\n    name: agent-llm-net\n    driver: bridge\n    internal: true"));
    assert!(compose_yaml.contains("sentinel-egress-net:"));

    // (d) Start failure triggers guaranteed container removal!
    *docker_st.fail_next_start.lock().unwrap() = true;
    let start_err = provider.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await;
    assert!(start_err.is_err());
    assert_eq!(provider.live_count(), 0);
    assert_eq!(docker_st.live.lock().unwrap().len(), 0);
    assert_eq!(docker_st.removed.lock().unwrap().len(), 1, "failed start must immediately remove created container");

    // (e) Max-concurrent-containers cap + Engine API exec env scrubbing + TTL reaping:
    let mut env_with_secrets = BTreeMap::new();
    env_with_secrets.insert("OPENAI_API_KEY".into(), "sk-canary-docker-ai-key-12345678".into());
    env_with_secrets.insert("CLOUD_SECRET_ACCESS_KEY".into(), "pk-forbidden-cloud".into());
    env_with_secrets.insert("INTERNAL_BACKEND_SECRET".into(), "ib-forbidden".into());
    env_with_secrets.insert("API_GATEWAY_TOKEN".into(), "gw-forbidden".into());
    env_with_secrets.insert("DATABASE_URL".into(), "postgres://secret".into());

    let h1 = provider
        .create(&SandboxSpec {
            image: Some("ghcr.io/omnisolo-llc/agent-codex:1.0".into()),
            network: NetworkMode::ProxyOnly { proxy_url: "http://127.0.0.1:3128".into() },
            limits: ResourceLimits { memory_mb: 1024, cpu_millis: 1500, pids: 128 },
            env: env_with_secrets.clone(),
            ..SandboxSpec::default()
        })
        .await
        .unwrap();
    let h2 = provider.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.unwrap();
    // 3rd concurrent container exceeds max_concurrent_containers = 2 -> NO_CAPACITY.
    let cap_err =
        provider.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.unwrap_err();
    assert_eq!(cap_err.code(), "NO_CAPACITY");

    // Verify Engine API create payload guardrails on h1!
    let (_, create_body) =
        docker_st.created.lock().unwrap().iter().find(|(cid, _)| Some(cid) == h1.native_id.as_ref()).unwrap().clone();
    assert_eq!(create_body["Image"], "ghcr.io/omnisolo-llc/agent-codex:1.0");
    assert_eq!(create_body["User"], "65534:65534");
    assert_eq!(create_body["HostConfig"]["Runtime"], "runsc");
    assert_eq!(create_body["HostConfig"]["CapDrop"], json!(["ALL"]));
    assert_eq!(create_body["HostConfig"]["SecurityOpt"], json!(["no-new-privileges:true"]));
    assert_eq!(create_body["HostConfig"]["ReadonlyRootfs"], true);
    assert_eq!(create_body["HostConfig"]["Privileged"], false);
    assert_eq!(create_body["HostConfig"]["PidsLimit"], 128);
    assert_eq!(create_body["HostConfig"]["Memory"], 1024 * 1024 * 1024);
    assert_eq!(create_body["HostConfig"]["NanoCpus"], 1_500_000_000);
    assert_eq!(create_body["HostConfig"]["NetworkMode"], "agent-llm-net");
    assert_eq!(create_body["HostConfig"]["Mounts"], json!([]));
    // Zero secrets or internal backend vars persisted on container create Env!
    let create_env_str = create_body["Env"].to_string();
    assert!(!create_env_str.contains("CLOUD_SECRET_ACCESS_KEY"));
    assert!(!create_env_str.contains("INTERNAL_BACKEND_SECRET"));
    assert!(!create_env_str.contains("API_GATEWAY_TOKEN"));
    assert!(!create_env_str.contains("sk-canary-docker-ai-key-12345678"));

    // Verify direct Engine API exec scrubs internal/DB vars and keeps only AI key + baseline.
    let exec_out = provider
        .exec(
            &h1,
            ProcessSpec::new("env")
                .env("CLOUD_SECRET_TOKEN", "forbidden-2")
                .env("API_GATEWAY_URL", "http://api-gateway:9000")
                .env("OPENAI_API_KEY", "sk-canary-docker-ai-key-12345678"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(exec_out.exit_code, 0);
    let last_exec = docker_st.exec_records.lock().unwrap().last().unwrap().clone();
    let exec_envs = last_exec["Env"].to_string();
    assert!(exec_envs.contains("OPENAI_API_KEY=sk-canary-docker-ai-key-12345678"));
    assert!(!exec_envs.contains("CLOUD_SECRET_"));
    assert!(!exec_envs.contains("INTERNAL_BACKEND"));
    assert!(!exec_envs.contains("API_GATEWAY"));
    assert!(!exec_envs.contains("DATABASE_URL"));

    // Verify Engine API exec fails closed on inspect HTTP 500 or null ExitCode (never defaults to exit 0!).
    *docker_st.fail_next_exec_inspect.lock().unwrap() = Some(500);
    assert!(provider.exec(&h1, ProcessSpec::new("true"), Duration::from_secs(5)).await.is_err());
    *docker_st.fail_next_exec_inspect.lock().unwrap() = Some(200); // Running: true, ExitCode: null
    assert!(provider.exec(&h1, ProcessSpec::new("true"), Duration::from_secs(5)).await.is_err());

    // Wait past 50ms TTL and verify reap_orphans reaps both expired containers!
    tokio::time::sleep(Duration::from_millis(80)).await;
    let reaped = provider.reap_orphans().await.unwrap();
    assert_eq!(reaped, 2, "TTL reaper must destroy expired containers");
    assert_eq!(provider.live_count(), 0);
    assert_eq!(docker_st.live.lock().unwrap().len(), 0);
    let _ = h2;

    // 2. Full Protobuf RPC E2E through agent-swarm-server + SwarmOrchestrator:
    // Verify completion cleanup AND mid-run cancellation cleanup!
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "probe",
        "/bin/sh",
        vec![
            "-c".into(),
            r#"
if [ "$1" = "sleep" ]; then sleep 20; exit 0; fi
printf 'ai=%s cs=%s gw=%s db=%s\n' "${OPENAI_API_KEY:-none}" "${CLOUD_SECRET_ACCESS_KEY:-stripped}" "${API_GATEWAY_TOKEN:-stripped}" "${DATABASE_URL:-stripped}"
"#
            .into(),
            "sh".into(),
            "{prompt}".into(),
        ],
    ))));
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider.clone())
        .config(OrchestratorConfig { default_task_timeout_ms: 15_000, ..OrchestratorConfig::default() })
        .build()
        .unwrap();
    let base = serve_router(router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) })).await;
    let http = reqwest::Client::new();

    // (a) Dedicated per-session gVisor task via Protobuf RPC -> completes & removes container!
    let mut req_env = BTreeMap::new();
    req_env.insert("OPENAI_API_KEY".into(), "sk-canary-rpc-gvisor-secret-9999".into());
    req_env.insert("CLOUD_SECRET_ACCESS_KEY".into(), "pk-must-be-stripped".into());
    req_env.insert("API_GATEWAY_TOKEN".into(), "gw-must-be-stripped".into());
    req_env.insert("DATABASE_URL".into(), "postgres://must-be-stripped".into());

    let (st, raw) = rpc_submit(
        &http,
        &base,
        pb::TaskRequest {
            harness: Some(custom_harness("probe")),
            prompt: "check".into(),
            env: req_env,
            isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
            sandbox_tier: Some(pb::SandboxTier::Gvisor as i32),
            ..Default::default()
        },
        true,
    )
    .await;
    assert_eq!(st, 200, "body: {}", String::from_utf8_lossy(&raw));
    let sub = pb::SubmitTaskResponse::decode(raw).unwrap();
    let res = sub.result.unwrap();
    assert_eq!(res.tier, pb::SandboxTier::Gvisor as i32);
    assert!(res.output.contains("cs=stripped"), "output: {}", res.output);
    assert!(res.output.contains("gw=stripped"), "output: {}", res.output);
    assert!(res.output.contains("db=stripped"), "output: {}", res.output);
    assert!(!res.output.contains("sk-canary-rpc-gvisor-secret-9999"), "AI secret must be redacted in output");
    assert!(res.output.contains(REDACTED), "output: {}", res.output);
    assert_eq!(provider.live_count(), 0, "dedicated container must be destroyed on completion");
    assert_eq!(docker_st.live.lock().unwrap().len(), 0);

    // (b) Mid-run cancellation via Protobuf CancelTask RPC -> guaranteed container removal!
    let (st_async, raw_async) = rpc_submit(
        &http,
        &base,
        pb::TaskRequest {
            harness: Some(custom_harness("probe")),
            prompt: "sleep".into(),
            isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
            sandbox_tier: Some(pb::SandboxTier::Gvisor as i32),
            ..Default::default()
        },
        false,
    )
    .await;
    assert_eq!(st_async, 200);
    let async_sub = pb::SubmitTaskResponse::decode(raw_async).unwrap();
    // Wait until the dedicated container is actually created on the mock daemon.
    for _ in 0..40 {
        if !docker_st.live.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(docker_st.live.lock().unwrap().len(), 1, "running task should have 1 live container");

    let cancel_resp = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CancelTask"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CancelTaskRequest { task_id: async_sub.task_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), 200);
    assert!(pb::CancelResponse::decode(cancel_resp.bytes().await.unwrap()).unwrap().cancelled);

    // Wait for cancellation teardown to complete.
    for _ in 0..80 {
        if docker_st.live.lock().unwrap().is_empty() && provider.live_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(provider.live_count(), 0, "cancelled container must be destroyed");
    assert_eq!(docker_st.live.lock().unwrap().len(), 0, "mock Docker daemon must have 0 containers left");

    // (c) Non-gVisor DockerProvider fails closed when caller requests SandboxTier::Gvisor!
    let plain_docker = Arc::new(DockerProvider::new(DockerConfig::on_demand(&docker_url, "agent-llm-net")));
    assert_eq!(plain_docker.tier(), SandboxTier::Container);
    let mut reg2 = HarnessRegistry::new();
    reg2.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot("probe", "/bin/echo", vec!["ok".into()]))));
    let orch_plain = SwarmOrchestrator::builder().registry(reg2).provider(plain_docker).build().unwrap();
    let plain_base =
        serve_router(router(AppState { orchestrator: Arc::clone(&orch_plain), token: Some(Arc::from(TOKEN)) })).await;
    let (fail_st, fail_raw) = rpc_submit(
        &http,
        &plain_base,
        pb::TaskRequest {
            harness: Some(custom_harness("probe")),
            prompt: "hi".into(),
            sandbox_tier: Some(pb::SandboxTier::Gvisor as i32),
            ..Default::default()
        },
        true,
    )
    .await;
    assert_eq!(fail_st, 403);
    let api_err = pb::ApiError::decode(fail_raw).unwrap();
    assert_eq!(api_err.code, "TIER_POLICY_VIOLATION");

    orch.shutdown(Duration::from_secs(2)).await;
    orch_plain.shutdown(Duration::from_secs(2)).await;
}

// ===========================================================================
// E2E 2: Hardened k3s / Kubernetes On-Demand Pod Spawning
// ===========================================================================

#[derive(Default)]
struct LoopbackK8sState {
    pods_created: Mutex<Vec<Value>>,
    netpols_created: Mutex<Vec<Value>>,
    pods_live: Mutex<HashMap<String, Value>>,
    netpols_live: Mutex<HashMap<String, Value>>,
    pods_deleted: Mutex<Vec<String>>,
    netpols_deleted: Mutex<Vec<String>>,
    next_pod_status: Mutex<Option<Value>>,
}

async fn spawn_loopback_k8s_api() -> (String, Arc<LoopbackK8sState>) {
    let state = Arc::new(LoopbackK8sState::default());

    async fn create_pod(
        State(st): State<Arc<LoopbackK8sState>>,
        AxumPath(_ns): AxumPath<String>,
        Json(mut body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let name = body["metadata"]["name"].as_str().unwrap_or("pod").to_owned();
        if let Some(custom_status) = st.next_pod_status.lock().unwrap().take() {
            body["status"] = custom_status;
        } else {
            body["status"] = json!({
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            });
        }
        st.pods_created.lock().unwrap().push(body.clone());
        st.pods_live.lock().unwrap().insert(name, body.clone());
        (StatusCode::CREATED, Json(body))
    }

    async fn get_pod(
        State(st): State<Arc<LoopbackK8sState>>,
        AxumPath((_ns, name)): AxumPath<(String, String)>,
    ) -> (StatusCode, Json<Value>) {
        match st.pods_live.lock().unwrap().get(&name).cloned() {
            Some(doc) => (StatusCode::OK, Json(doc)),
            None => (StatusCode::NOT_FOUND, Json(json!({ "message": "not found" }))),
        }
    }

    async fn list_pods(State(st): State<Arc<LoopbackK8sState>>, AxumPath(_ns): AxumPath<String>) -> Json<Value> {
        // Real kube-apiserver PodList omits per-item `kind` and `apiVersion` fields!
        let items: Vec<Value> = st
            .pods_live
            .lock()
            .unwrap()
            .values()
            .cloned()
            .map(|mut doc| {
                if let Some(obj) = doc.as_object_mut() {
                    obj.remove("kind");
                    obj.remove("apiVersion");
                }
                doc
            })
            .collect();
        Json(json!({ "apiVersion": "v1", "kind": "PodList", "items": items }))
    }

    async fn delete_pod(
        State(st): State<Arc<LoopbackK8sState>>,
        AxumPath((_ns, name)): AxumPath<(String, String)>,
    ) -> (StatusCode, Json<Value>) {
        st.pods_live.lock().unwrap().remove(&name);
        st.pods_deleted.lock().unwrap().push(name);
        (StatusCode::OK, Json(json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" })))
    }

    async fn exec_pod(AxumPath((_ns, name)): AxumPath<(String, String)>, Json(body): Json<Value>) -> Json<Value> {
        let env_keys: Vec<String> = body["env"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
        Json(json!({
            "exit_code": 0,
            "stdout": format!("pod={name} keys={}", env_keys.join(",")),
            "stderr": ""
        }))
    }

    async fn create_netpol(
        State(st): State<Arc<LoopbackK8sState>>,
        AxumPath(_ns): AxumPath<String>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let name = body["metadata"]["name"].as_str().unwrap_or("np").to_owned();
        st.netpols_created.lock().unwrap().push(body.clone());
        st.netpols_live.lock().unwrap().insert(name, body.clone());
        (StatusCode::CREATED, Json(body))
    }

    async fn delete_netpol(
        State(st): State<Arc<LoopbackK8sState>>,
        AxumPath((_ns, name)): AxumPath<(String, String)>,
    ) -> (StatusCode, Json<Value>) {
        st.netpols_live.lock().unwrap().remove(&name);
        st.netpols_deleted.lock().unwrap().push(name);
        (StatusCode::OK, Json(json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" })))
    }

    let app = Router::new()
        .route("/api/v1/namespaces/{ns}/pods", post(create_pod).get(list_pods))
        .route("/api/v1/namespaces/{ns}/pods/{name}", get(get_pod).delete(delete_pod))
        .route("/api/v1/namespaces/{ns}/pods/{name}/exec", post(exec_pod))
        .route("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies", post(create_netpol))
        .route("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}", delete(delete_netpol))
        .with_state(Arc::clone(&state));
    let url = serve_router(app).await;
    (url, state)
}

#[tokio::test]
async fn e2e_2_k3s_pod_spawn_hardening_rbac_and_cleanup() {
    let (k8s_url, k8s_st) = spawn_loopback_k8s_api().await;
    let dir = tempfile::Builder::new().prefix("e2e-k8s").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    // Verify shipped RBAC & CiliumNetworkPolicy manifest contains least-privilege namespace-scoped RBAC (zero cluster-admin!).
    let rbac_yaml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k8s/rbac-on-demand-sandboxes.yaml"),
    )
    .expect("deploy/k8s/rbac-on-demand-sandboxes.yaml exists");
    let rbac_body: String =
        rbac_yaml.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
    assert!(rbac_body.contains("kind: Role\n"));
    assert!(rbac_body.contains("kind: RoleBinding\n"));
    assert!(rbac_body.contains("kind: CiliumNetworkPolicy\n"));
    assert!(rbac_body.contains("169.254.0.0/16"));
    assert!(rbac_body.contains("192.168.0.0/16"));
    assert!(rbac_body.contains("matchName: \"sentinel-proxy.agent-swarm.svc.cluster.local\""));
    assert!(!rbac_body.contains("sentinel-proxy.*"));
    assert!(!rbac_body.contains("kind: ClusterRole"));
    assert!(!rbac_body.contains("cluster-admin"));

    // System namespace must be rejected fail-closed.
    let bad_ns = K8sAgentSandboxProvider::new(K8sConfig::on_demand_pods(&k8s_url, "kube-system"));
    assert_eq!(
        bad_ns.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.unwrap_err().code(),
        "INVALID_REQUEST"
    );

    // Plain non-gVisor k3s Pod (runtime_class: None) reports SandboxTier::Container and FAILS CLOSED on Gvisor/MicroVm!
    let mut plain_k8s_cfg = K8sConfig::on_demand_pods(&k8s_url, "agent-swarm-sandboxes");
    plain_k8s_cfg.runtime_class = None;
    let plain_k8s = Arc::new(K8sAgentSandboxProvider::new(plain_k8s_cfg));
    assert_eq!(plain_k8s.tier(), SandboxTier::Container);
    let mut reg_plain_k8s = HarnessRegistry::new();
    reg_plain_k8s.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "k8s-agent",
        "/bin/echo",
        vec!["never".into()],
    ))));
    let orch_plain_k8s = SwarmOrchestrator::builder().registry(reg_plain_k8s).provider(plain_k8s).build().unwrap();
    let plain_k8s_base =
        serve_router(router(AppState { orchestrator: Arc::clone(&orch_plain_k8s), token: Some(Arc::from(TOKEN)) }))
            .await;
    let http_check = reqwest::Client::new();
    for demanded in [pb::SandboxTier::Gvisor as i32, pb::SandboxTier::MicroVm as i32] {
        let (st, raw) = rpc_submit(
            &http_check,
            &plain_k8s_base,
            pb::TaskRequest {
                harness: Some(custom_harness("k8s-agent")),
                prompt: "no-downgrade".into(),
                sandbox_tier: Some(demanded),
                ..Default::default()
            },
            true,
        )
        .await;
        assert_eq!(st, 403, "plain k3s pod must fail closed when requesting stronger tier {demanded}");
        assert_eq!(pb::ApiError::decode(raw).unwrap().code, "TIER_POLICY_VIOLATION");
    }
    orch_plain_k8s.shutdown(Duration::from_secs(2)).await;

    // Local wrapper simulating `kubectl exec` for end-to-end Protobuf RPC execution.
    let exec_script = write_executable(
        dir.path(),
        "mock-k8s-exec.py",
        &format!(
            r#"#!/usr/bin/env python3
import os, pathlib, sys
pod = sys.argv[1]
cmd = sys.argv[2:]
root = pathlib.Path({root:?}) / pod
for d in ("home/agent", "tmp", "workspace"):
    (root / d).mkdir(parents=True, exist_ok=True)
def remap(val: str) -> str:
    for prefix in ("/home/agent", "/tmp", "/workspace"):
        if val == prefix or val.startswith(prefix + "/"):
            return str(root) + val
    if "=" in val:
        k, v = val.split("=", 1)
        if k in ("HOME", "TMPDIR", "TMP", "TEMP", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
            return f"{{k}}={{remap(v)}}"
    return val
env = dict(os.environ)
env["HOME"] = str(root / "home/agent")
env["TMPDIR"] = str(root / "tmp")
mapped = [cmd[0]] + [remap(a) for a in cmd[1:]]
os.chdir(root / "workspace")
os.execvpe(mapped[0], mapped, env)
"#,
            root = dir.path().join("pods").to_string_lossy().into_owned()
        ),
    );

    let mut cfg = K8sConfig::on_demand_pods(&k8s_url, "agent-swarm-sandboxes")
        .with_allowed_images(["ghcr.io/omnisolo-llc/agent-*", "debian:stable-slim"]);
    cfg.proxy = Some(K8sProxyTarget {
        pod_selector: BTreeMap::from([("app.kubernetes.io/name".into(), "sentinel-proxy".into())]),
        namespace_selector: BTreeMap::from([("kubernetes.io/metadata.name".into(), "agent-swarm".into())]),
        port: 3128,
        ..K8sProxyTarget::default()
    });
    cfg.pod_ttl_s = Some(1);
    let direct_provider = K8sAgentSandboxProvider::new(cfg.clone());

    // Untrusted image and Host networking rejected before hitting K8s API!
    let bad_img =
        SandboxSpec { image: Some("evil/miner:latest".into()), network: NetworkMode::None, ..SandboxSpec::default() };
    assert_eq!(direct_provider.create(&bad_img).await.unwrap_err().code(), "INVALID_REQUEST");
    let bad_host_net = SandboxSpec { network: NetworkMode::Host, ..SandboxSpec::default() };
    assert_eq!(direct_provider.create(&bad_host_net).await.unwrap_err().code(), "INVALID_REQUEST");
    assert!(k8s_st.pods_created.lock().unwrap().is_empty());

    // Readiness failure (Failed phase AND premature Succeeded exit) triggers guaranteed cleanup of Pod + NetworkPolicy!
    for bad_status in [
        json!({ "phase": "Failed", "reason": "ImagePullBackOff" }),
        json!({ "phase": "Succeeded", "reason": "Completed" }),
    ] {
        *k8s_st.next_pod_status.lock().unwrap() = Some(bad_status);
        let fail_res = direct_provider
            .create(&SandboxSpec {
                network: NetworkMode::ProxyOnly { proxy_url: "http://sentinel.agent-swarm.svc:3128".into() },
                ..SandboxSpec::default()
            })
            .await;
        assert!(fail_res.is_err());
        assert_eq!(direct_provider.live_count(), 0);
        assert!(k8s_st.pods_live.lock().unwrap().is_empty(), "failed pod must be deleted immediately");
        assert!(k8s_st.netpols_live.lock().unwrap().is_empty(), "failed pod networkpolicy must be deleted immediately");
    }

    // Direct API Pod create + spec assertions + env scrubbing + TTL reaping!
    let h = direct_provider
        .create(&SandboxSpec {
            image: Some("ghcr.io/omnisolo-llc/agent-acp:2.0".into()),
            tenant_id: Some("tenant-k3s".into()),
            network: NetworkMode::ProxyOnly { proxy_url: "http://sentinel.agent-swarm.svc:3128".into() },
            env: BTreeMap::from([
                ("OPENAI_API_KEY".into(), "sk-canary-k8s-ai-key-55555555".into()),
                ("CLOUD_SECRET_ACCESS_KEY".into(), "pk-strip-k8s".into()),
                ("INTERNAL_BACKEND_SECRET".into(), "ib-strip-k8s".into()),
                ("API_GATEWAY_TOKEN".into(), "gw-strip-k8s".into()),
            ]),
            ..SandboxSpec::default()
        })
        .await
        .unwrap();

    let pod_doc = k8s_st.pods_created.lock().unwrap().last().unwrap().clone();
    assert_eq!(pod_doc["kind"], "Pod");
    assert_eq!(pod_doc["metadata"]["namespace"], "agent-swarm-sandboxes");
    assert_eq!(pod_doc["spec"]["runtimeClassName"], "gvisor");
    assert_eq!(pod_doc["spec"]["automountServiceAccountToken"], false);
    assert_eq!(pod_doc["spec"]["enableServiceLinks"], false);
    assert_eq!(pod_doc["spec"]["hostNetwork"], false);
    assert_eq!(pod_doc["spec"]["hostPID"], false);
    assert_eq!(pod_doc["spec"]["hostIPC"], false);
    assert_eq!(pod_doc["spec"]["restartPolicy"], "Never");
    assert_eq!(pod_doc["spec"]["activeDeadlineSeconds"], 1);
    assert_eq!(pod_doc["spec"]["securityContext"]["runAsNonRoot"], true);
    let container = &pod_doc["spec"]["containers"][0];
    assert_eq!(container["image"], "ghcr.io/omnisolo-llc/agent-acp:2.0");
    assert_eq!(container["securityContext"]["runAsNonRoot"], true);
    assert_eq!(container["securityContext"]["privileged"], false);
    assert_eq!(container["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(container["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
    let pod_json_str = pod_doc.to_string();
    assert!(!pod_json_str.contains("CLOUD_SECRET_"));
    assert!(!pod_json_str.contains("INTERNAL_BACKEND_SECRET"));
    assert!(!pod_json_str.contains("API_GATEWAY"));
    assert!(!pod_json_str.contains("sk-canary-k8s-ai-key-55555555"), "secrets must never be persisted in Pod spec");

    // Verify NetworkPolicy was created allowing only sentinel-proxy:3128.
    let np_doc = k8s_st.netpols_created.lock().unwrap().last().unwrap().clone();
    assert_eq!(np_doc["metadata"]["namespace"], "agent-swarm-sandboxes");
    assert_eq!(np_doc["spec"]["ingress"], json!([]));
    assert_eq!(np_doc["spec"]["egress"][0]["ports"][0]["port"], 3128);

    // Direct API exec verifies internal/gateway env stripping.
    let ex = direct_provider
        .exec(
            &h,
            ProcessSpec::new("env")
                .env("OPENAI_API_KEY", "sk-canary-k8s-ai-key-55555555")
                .env("CLOUD_SECRET_ACCESS_KEY", "pk-strip")
                .env("API_GATEWAY_TOKEN", "gw-strip"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(ex.stdout.contains("OPENAI_API_KEY"));
    assert!(!ex.stdout.contains("CLOUD_SECRET_"));
    assert!(!ex.stdout.contains("API_GATEWAY"));

    // Wait >1s TTL and reap via reap_orphans().
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(direct_provider.reap_orphans().await.unwrap(), 1);
    assert_eq!(direct_provider.live_count(), 0);
    assert!(k8s_st.pods_live.lock().unwrap().is_empty());
    assert!(k8s_st.netpols_live.lock().unwrap().is_empty());

    // Full Protobuf RPC roundtrip through agent-swarm-server -> K8sSandbox tier -> cleanup!
    let mut rpc_cfg = cfg;
    rpc_cfg.pod_ttl_s = Some(600);
    rpc_cfg.transport = K8sTransport::HttpApi {
        api_server: k8s_url,
        bearer_token_env: None,
        exec_wrapper: Some(CommandTemplate::new(&[exec_script.to_str().unwrap(), "{native_id}"])),
    };
    let rpc_provider = Arc::new(K8sAgentSandboxProvider::new(rpc_cfg));
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "k8s-agent",
        "/bin/sh",
        vec![
            "-c".into(),
            "printf 'k8s-ok backend=%s ai_set=%s\\n' \"${INTERNAL_BACKEND_API_KEY:-none}\" \"$([ -n \"$OPENAI_API_KEY\" ] && echo yes || echo no)\"".into(),
        ],
    ))));
    let orch = SwarmOrchestrator::builder().registry(reg).provider(rpc_provider.clone()).build().unwrap();
    let base = serve_router(router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) })).await;
    let http = reqwest::Client::new();

    let (st, raw) = rpc_submit(
        &http,
        &base,
        pb::TaskRequest {
            harness: Some(custom_harness("k8s-agent")),
            prompt: "run".into(),
            env: BTreeMap::from([
                ("OPENAI_API_KEY".into(), "sk-canary-k8s-rpc-11223344".into()),
                ("INTERNAL_BACKEND_API_KEY".into(), "ib-must-be-stripped".into()),
            ]),
            isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
            sandbox_tier: Some(pb::SandboxTier::K8sSandbox as i32),
            ..Default::default()
        },
        true,
    )
    .await;
    assert_eq!(st, 200, "body: {}", String::from_utf8_lossy(&raw));
    let res = pb::SubmitTaskResponse::decode(raw).unwrap().result.unwrap();
    assert_eq!(res.tier, pb::SandboxTier::K8sSandbox as i32);
    assert_eq!(res.output.trim(), "k8s-ok backend=none ai_set=yes");
    assert_eq!(rpc_provider.live_count(), 0, "ephemeral k3s pod must be cleaned up on completion");
    assert!(k8s_st.pods_live.lock().unwrap().is_empty());
    assert!(k8s_st.netpols_live.lock().unwrap().is_empty());
    orch.shutdown(Duration::from_secs(2)).await;
}

// ===========================================================================
// E2E 3: Host MicroVM (shared_sandbox vs per_session_microvm + Skills + Fail-Closed)
// ===========================================================================

#[tokio::test]
async fn e2e_3_microvm_shared_vs_per_session_skills_and_fail_closed() {
    let dir = tempfile::Builder::new().prefix("e2e-microvm").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let vm_root = dir.path().join("vms");
    std::fs::create_dir_all(&vm_root).unwrap();

    // Host read-only skills directory mounted into the guest MicroVM.
    let skills_dir = dir.path().join("skills");
    std::fs::create_dir_all(&skills_dir).unwrap();
    std::fs::write(skills_dir.join("research.md"), "SKILL_PAYLOAD=alpha-skill-v1\n").unwrap();
    std::fs::set_permissions(skills_dir.join("research.md"), std::fs::Permissions::from_mode(0o444)).unwrap();

    // Mock Boxlite CLI script implementing `run`, `exec`, and `rm` with
    // per-VM filesystem isolation, read-only skills mount verification, and
    // real guest command execution!
    let mock_boxlite = write_executable(
        dir.path(),
        "mock-boxlite",
        &format!(
            r#"#!/usr/bin/env python3
import os, pathlib, shutil, sys

VM_ROOT = pathlib.Path({vm_root:?})
sub = sys.argv[1]
args = sys.argv[2:]

def map_guest(base: pathlib.Path, val: str) -> str:
    for prefix in ("/home/agent", "/tmp", "/workspace"):
        if val == prefix or val.startswith(prefix + "/"):
            return str(base) + val
    return val

if sub == "run":
    name = ""
    vol = ""
    i = 0
    while i < len(args):
        if args[i] == "--name":
            name = args[i + 1]; i += 2
        elif args[i] == "--volume":
            vol = args[i + 1]; i += 2
        elif args[i] in ("--cpus", "--memory", "--network"):
            i += 2
        else:
            i += 1
    vm_id = f"vm_{{name}}"
    base = VM_ROOT / vm_id
    for d in ("home/agent", "tmp", "workspace"):
        (base / d).mkdir(parents=True, exist_ok=True)
    (base / "volume.txt").write_text(vol, encoding="utf-8")
    print(vm_id)
elif sub == "exec":
    env = dict(os.environ)
    cwd = "/workspace"
    vm_name = ""
    i = 0
    while i < len(args):
        if args[i] == "--env":
            k, _, v = args[i + 1].partition("=")
            env[k] = v
            i += 2
        elif args[i] == "--workdir":
            cwd = args[i + 1]
            i += 2
        elif args[i] == "--":
            i += 1
            break
        else:
            vm_name = args[i]
            i += 1
    cmd = args[i:]
    vm_id = f"vm_{{vm_name}}"
    base = VM_ROOT / vm_id
    if not base.is_dir():
        sys.stderr.write(f"vm not found: {{vm_id}}\n")
        sys.exit(1)
    for k in ("HOME", "TMPDIR", "TMP", "TEMP", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        if k in env:
            env[k] = map_guest(base, env[k])
    host_cwd = map_guest(base, cwd)
    for d in (env.get("HOME"), env.get("TMPDIR"), host_cwd):
        if d:
            pathlib.Path(d).mkdir(parents=True, exist_ok=True)
    vol = (base / "volume.txt").read_text(encoding="utf-8").strip()
    env["MOCK_VM_ID"] = vm_id
    env["MOCK_VM_SKILLS"] = vol.split(":")[0] if vol else ""
    mapped_cmd = [cmd[0]] + [map_guest(base, a) for a in cmd[1:]]
    os.chdir(host_cwd)
    os.execvpe(mapped_cmd[0], mapped_cmd, env)
elif sub == "rm":
    name = [a for a in args if a != "--force"][-1]
    shutil.rmtree(VM_ROOT / f"vm_{{name}}", ignore_errors=True)
else:
    sys.stderr.write(f"unknown subcommand: {{sub}}\n")
    sys.exit(2)
"#,
            vm_root = vm_root.to_string_lossy().into_owned()
        ),
    );

    let boxlite_cfg =
        BoxliteConfig { binary: Some(mock_boxlite.to_string_lossy().into_owned()), ..BoxliteConfig::default() };
    let vm_cfg = MicroVmConfig::new(MicroVmBackendConfig::Boxlite(boxlite_cfg), dir.path().join("vm-state"))
        .with_read_only_mount(&skills_dir, "/skills")
        .with_ai_keys_only();
    let vm_provider = Arc::new(MicroVmProvider::new(vm_cfg).unwrap());

    // Also verify Firecracker read-only skills drive plan generation!
    let fc_cfg = FirecrackerConfig {
        firecracker_bin: Some("/usr/bin/firecracker".into()),
        jailer_bin: Some("/usr/bin/jailer".into()),
        kernel_image: Some("/images/vmlinux".into()),
        rootfs_image: Some("/images/rootfs.ext4".into()),
        tap_device: Some("tap0".into()),
        ..FirecrackerConfig::default()
    };
    let fc_provider = MicroVmProvider::new(
        MicroVmConfig::new(MicroVmBackendConfig::Firecracker(fc_cfg), dir.path().join("fc-state"))
            .with_read_only_mount(dir.path().join("skills.squashfs"), "/skills"),
    )
    .unwrap();
    let fc_plan = fc_provider.firecracker_plan(&SandboxSpec::default(), "fc-1").unwrap();
    assert!(
        fc_plan
            .api_calls
            .iter()
            .any(|c| c.path == "/drives/ro_0" && c.body["is_read_only"] == true && c.body["is_root_device"] == false),
        "Firecracker plan must mount skills drive read-only"
    );

    // Agent script that proves isolation, concurrency, and read-only skills capability.
    let agent_script = write_executable(
        dir.path(),
        "vm-agent.sh",
        r#"#!/bin/sh
set -e
PROMPT="$1"
# Write a per-session marker into HOME, TMPDIR, and CWD, then pause briefly
# so two concurrent shared_sandbox sessions overlap in time!
printf '%s' "$PROMPT" > "$HOME/session_marker.txt"
printf '%s' "$PROMPT" > "$TMPDIR/tmp_marker.txt"
printf '%s' "$PROMPT" > "./work_marker.txt"
sleep 0.25
SKILL_TEXT="$(cat "$MOCK_VM_SKILLS/research.md" | tr -d '\n')"
READ_HOME="$(cat "$HOME/session_marker.txt")"
READ_TMP="$(cat "$TMPDIR/tmp_marker.txt")"
READ_WORK="$(cat "./work_marker.txt")"
printf 'vm=%s home=%s tmp=%s cwd=%s markers=%s/%s/%s skill=%s\n' \
  "$MOCK_VM_ID" "$HOME" "$TMPDIR" "$(pwd)" "$READ_HOME" "$READ_TMP" "$READ_WORK" "$SKILL_TEXT"
"#,
    );

    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "vm-agent",
        agent_script.to_string_lossy().into_owned(),
        vec!["{prompt}".into()],
    ))));
    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(vm_provider.clone())
        .config(OrchestratorConfig {
            default_task_timeout_ms: 15_000,
            max_sessions_per_shared_sandbox: 2,
            ..OrchestratorConfig::default()
        })
        .build()
        .unwrap();
    let base = serve_router(router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) })).await;
    let http = reqwest::Client::new();

    // Verify caller-supplied spec.read_only_mounts outside allowed_bind_roots and `-flag` image injection fail closed!
    let bad_ro = SandboxSpec {
        read_only_mounts: vec![ReadOnlyMount { host_path: PathBuf::from("/etc/passwd"), guest_path: "/mnt/p".into() }],
        network: NetworkMode::None,
        ..SandboxSpec::default()
    };
    assert_eq!(vm_provider.create(&bad_ro).await.unwrap_err().code(), "INVALID_REQUEST");
    let bad_flag_img =
        SandboxSpec { image: Some("--privileged".into()), network: NetworkMode::None, ..SandboxSpec::default() };
    assert_eq!(vm_provider.create(&bad_flag_img).await.unwrap_err().code(), "INVALID_REQUEST");

    // --- Part A: shared_sandbox with TWO CONCURRENT sessions inside the SAME MicroVM ---
    let req_a = pb::TaskRequest {
        harness: Some(custom_harness("vm-agent")),
        prompt: "alpha-secret".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let req_b = pb::TaskRequest {
        harness: Some(custom_harness("vm-agent")),
        prompt: "beta-secret".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let ((st_a, raw_a), (st_b, raw_b)) =
        tokio::join!(rpc_submit(&http, &base, req_a, true), rpc_submit(&http, &base, req_b, true),);
    assert_eq!(st_a, 200, "A failed: {}", String::from_utf8_lossy(&raw_a));
    assert_eq!(st_b, 200, "B failed: {}", String::from_utf8_lossy(&raw_b));
    let res_a = pb::SubmitTaskResponse::decode(raw_a).unwrap().result.unwrap();
    let res_b = pb::SubmitTaskResponse::decode(raw_b).unwrap().result.unwrap();

    let field = |out: &str, key: &str| -> String {
        out.split_whitespace()
            .find_map(|tok| tok.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("missing `{key}` in `{out}`"))
            .to_owned()
    };
    let vm_a = field(&res_a.output, "vm");
    let vm_b = field(&res_b.output, "vm");
    assert_eq!(vm_a, vm_b, "two concurrent shared_sandbox sessions MUST share the SAME warm MicroVM");
    assert_eq!(res_a.slot_id, res_b.slot_id);
    assert_eq!(vm_provider.live_count(), 1, "only ONE warm MicroVM should be booted for shared_sandbox");
    assert_ne!(field(&res_a.output, "home"), field(&res_b.output, "home"), "HOME must be isolated per session");
    assert_ne!(field(&res_a.output, "tmp"), field(&res_b.output, "tmp"), "TMPDIR must be isolated per session");
    assert_ne!(field(&res_a.output, "cwd"), field(&res_b.output, "cwd"), "workdir must be isolated per session");
    assert_eq!(field(&res_a.output, "markers"), "alpha-secret/alpha-secret/alpha-secret");
    assert_eq!(field(&res_b.output, "markers"), "beta-secret/beta-secret/beta-secret");
    assert_eq!(field(&res_a.output, "skill"), "SKILL_PAYLOAD=alpha-skill-v1");
    assert_eq!(field(&res_b.output, "skill"), "SKILL_PAYLOAD=alpha-skill-v1");

    // Closing session A cleans up only session A's isolated dirs without destroying the warm VM or session B!
    let close_a = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/CloseSession"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::CloseSessionRequest { session_id: res_a.session_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(close_a.status(), 200);
    assert!(!Path::new(&field(&res_a.output, "home")).exists(), "closed session A HOME must be cleaned up");
    assert!(Path::new(&field(&res_b.output, "home")).exists(), "sibling session B HOME must remain intact");
    assert_eq!(vm_provider.live_count(), 1, "warm shared MicroVM remains alive");

    // --- Part A2: Multi-tenant shared_sandbox isolation + max_sessions_per_shared_sandbox enforcement ---
    // Tenant A gets 2 concurrent sessions sharing ONE warm MicroVM; Tenant B gets a DISTINCT MicroVM (zero cross-tenant sharing);
    // a 3rd concurrent session for Tenant A exceeds max_sessions_per_shared_sandbox=2 and spawns a second Tenant-A VM!
    let req_ta1 = pb::TaskRequest {
        tenant_id: Some("tenant-a".into()),
        multi_tenant: true,
        harness: Some(custom_harness("vm-agent")),
        prompt: "ta-1".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let req_ta2 = pb::TaskRequest {
        tenant_id: Some("tenant-a".into()),
        multi_tenant: true,
        harness: Some(custom_harness("vm-agent")),
        prompt: "ta-2".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let req_ta3 = pb::TaskRequest {
        tenant_id: Some("tenant-a".into()),
        multi_tenant: true,
        harness: Some(custom_harness("vm-agent")),
        prompt: "ta-3".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let req_tb1 = pb::TaskRequest {
        tenant_id: Some("tenant-b".into()),
        multi_tenant: true,
        harness: Some(custom_harness("vm-agent")),
        prompt: "tb-1".into(),
        isolation_mode: Some(pb::IsolationMode::SharedSandbox as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let ((st_ta1, raw_ta1), (st_ta2, raw_ta2), (st_ta3, raw_ta3), (st_tb1, raw_tb1)) = tokio::join!(
        rpc_submit(&http, &base, req_ta1, true),
        rpc_submit(&http, &base, req_ta2, true),
        rpc_submit(&http, &base, req_ta3, true),
        rpc_submit(&http, &base, req_tb1, true),
    );
    assert_eq!(st_ta1, 200);
    assert_eq!(st_ta2, 200);
    assert_eq!(st_ta3, 200);
    assert_eq!(st_tb1, 200);
    let r_ta1 = pb::SubmitTaskResponse::decode(raw_ta1).unwrap().result.unwrap();
    let r_ta2 = pb::SubmitTaskResponse::decode(raw_ta2).unwrap().result.unwrap();
    let r_ta3 = pb::SubmitTaskResponse::decode(raw_ta3).unwrap().result.unwrap();
    let r_tb1 = pb::SubmitTaskResponse::decode(raw_tb1).unwrap().result.unwrap();
    let vm_ta1 = field(&r_ta1.output, "vm");
    let vm_ta2 = field(&r_ta2.output, "vm");
    let vm_ta3 = field(&r_ta3.output, "vm");
    let vm_tb1 = field(&r_tb1.output, "vm");
    // Tenant B MUST NEVER share a VM with Tenant A or the untagged VM!
    assert_ne!(vm_tb1, vm_a);
    assert_ne!(vm_tb1, vm_ta1);
    assert_ne!(vm_tb1, vm_ta2);
    assert_ne!(vm_tb1, vm_ta3);
    // Tenant A's 3 concurrent sessions must respect max_sessions_per_shared_sandbox=2:
    // exactly 2 distinct Tenant-A VMs (2 on one, 1 on the other), NEVER all 3 on 1!
    let mut ta_counts = HashMap::<String, usize>::new();
    for v in [&vm_ta1, &vm_ta2, &vm_ta3] {
        *ta_counts.entry(v.clone()).or_insert(0) += 1;
    }
    assert_eq!(ta_counts.len(), 2, "3 concurrent sessions with cap=2 must split across 2 VMs: {ta_counts:?}");
    assert!(ta_counts.values().all(|&c| c <= 2), "no shared VM may exceed cap=2: {ta_counts:?}");
    let shared_live_before_per = vm_provider.live_count();
    assert_eq!(shared_live_before_per, 4, "1 untagged + 2 tenant-a + 1 tenant-b warm shared VMs");

    // --- Part B: per_session_microvm boots TWO DISTINCT MicroVMs and destroys BOTH on exit ---
    let per_a = pb::TaskRequest {
        harness: Some(custom_harness("vm-agent")),
        prompt: "isolated-1".into(),
        isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let per_b = pb::TaskRequest {
        harness: Some(custom_harness("vm-agent")),
        prompt: "isolated-2".into(),
        isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
        sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
        ..Default::default()
    };
    let ((st_p1, raw_p1), (st_p2, raw_p2)) =
        tokio::join!(rpc_submit(&http, &base, per_a, true), rpc_submit(&http, &base, per_b, true),);
    assert_eq!(st_p1, 200, "P1 failed: {}", String::from_utf8_lossy(&raw_p1));
    assert_eq!(st_p2, 200, "P2 failed: {}", String::from_utf8_lossy(&raw_p2));
    let res_p1 = pb::SubmitTaskResponse::decode(raw_p1).unwrap().result.unwrap();
    let res_p2 = pb::SubmitTaskResponse::decode(raw_p2).unwrap().result.unwrap();
    let p1_vm = field(&res_p1.output, "vm");
    let p2_vm = field(&res_p2.output, "vm");
    assert_ne!(p1_vm, p2_vm, "per_session_microvm sessions MUST boot distinct MicroVM IDs");
    assert_ne!(p1_vm, vm_a);
    assert_ne!(p2_vm, vm_a);
    assert!(!vm_root.join(&p1_vm).exists(), "dedicated MicroVM 1 must be destroyed on exit");
    assert!(!vm_root.join(&p2_vm).exists(), "dedicated MicroVM 2 must be destroyed on exit");
    assert_eq!(
        vm_provider.live_count(),
        shared_live_before_per,
        "only the warm shared VMs should remain live after per_session_microvm teardown"
    );

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(vm_provider.live_count(), 0, "shutdown destroys all VMs");

    // --- Part B2: Cancel while waiting on a saturated shared slot aborts immediately (does not hang for slot_wait_timeout_ms) ---
    let mut reg_wait = HarnessRegistry::new();
    reg_wait.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "blocker",
        "/bin/sh",
        vec!["-c".into(), "sleep 15".into()],
    ))));
    let orch_wait = SwarmOrchestrator::builder()
        .registry(reg_wait)
        .provider(vm_provider.clone())
        .config(OrchestratorConfig {
            default_max_slots: 1,
            max_sessions_per_shared_sandbox: 1,
            slot_wait_timeout_ms: 20_000,
            default_task_timeout_ms: 25_000,
            ..OrchestratorConfig::default()
        })
        .build()
        .unwrap();
    let holder = orch_wait
        .submit(
            agent_swarm_core::TaskRequest::new(HarnessKind::Custom("blocker".into()), "hold")
                .with_isolation_mode(IsolationMode::SharedSandbox)
                .with_sandbox_tier(SandboxTier::MicroVm),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let waiter = orch_wait
        .submit(
            agent_swarm_core::TaskRequest::new(HarnessKind::Custom("blocker".into()), "wait")
                .with_isolation_mode(IsolationMode::SharedSandbox)
                .with_sandbox_tier(SandboxTier::MicroVm),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = tokio::time::Instant::now();
    assert!(orch_wait.cancel_task(&waiter.task_id));
    let cancel_err = tokio::time::timeout(Duration::from_secs(2), waiter.wait())
        .await
        .expect("cancelled waiter must abort promptly, not hang for slot_wait_timeout_ms")
        .unwrap_err();
    assert_eq!(cancel_err.code, "CANCELLED");
    assert!(t0.elapsed() < Duration::from_secs(2));
    orch_wait.cancel_task(&holder.task_id);
    let _ = holder.wait().await;
    orch_wait.shutdown(Duration::from_secs(2)).await;
    assert_eq!(vm_provider.live_count(), 0);

    // --- Part C: Fail-closed when MicroVM backend binary is missing (NEVER downgrade to LocalProcess!) ---
    let local_provider =
        Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("local"))).unwrap());
    let missing_vm = Arc::new(
        MicroVmProvider::new(MicroVmConfig::new(
            MicroVmBackendConfig::Boxlite(BoxliteConfig {
                binary: Some("/nonexistent/boxlite-binary".into()),
                ..BoxliteConfig::default()
            }),
            dir.path().join("missing-vm-state"),
        ))
        .unwrap(),
    );
    let mut reg_fc = HarnessRegistry::new();
    reg_fc.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "vm-agent",
        "/bin/echo",
        vec!["SHOULD_NEVER_RUN_LOCAL".into()],
    ))));
    let orch_fc = SwarmOrchestrator::builder()
        .registry(reg_fc)
        .provider(local_provider.clone())
        .provider(missing_vm)
        .build()
        .unwrap();
    let base_fc =
        serve_router(router(AppState { orchestrator: Arc::clone(&orch_fc), token: Some(Arc::from(TOKEN)) })).await;
    let (fail_st, fail_raw) = rpc_submit(
        &http,
        &base_fc,
        pb::TaskRequest {
            harness: Some(custom_harness("vm-agent")),
            prompt: "hello".into(),
            isolation_mode: Some(pb::IsolationMode::PerSessionMicrovm as i32),
            sandbox_tier: Some(pb::SandboxTier::MicroVm as i32),
            ..Default::default()
        },
        true,
    )
    .await;
    assert_eq!(fail_st, 502, "missing MicroVM binary must fail closed");
    let err = pb::ApiError::decode(fail_raw).unwrap();
    assert_eq!(err.code, "SANDBOX_ERROR");
    assert_eq!(local_provider.live_count(), 0, "MUST NEVER silently downgrade to LocalProcess!");
    orch_fc.shutdown(Duration::from_secs(2)).await;
}

// ===========================================================================
// E2E 4: SentinelProxy Egress Isolation + Read-Only Guard + Write-Only Secret Redaction
// ===========================================================================

async fn send_proxy_raw(proxy: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await.unwrap().unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn e2e_4_proxy_egress_isolation_readonly_guard_and_secret_redaction() {
    let real_ai_key = "sk-canary-writeonly-e2e-9988776655";
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let llm_auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let ro_hits = Arc::new(AtomicUsize::new(0));

    // Mock upstream LLM API (accepts POST, checks real swapped Bearer token, intentionally echoes it back).
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    {
        let hits = Arc::clone(&llm_hits);
        let auths = Arc::clone(&llm_auths);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = llm_listener.accept().await else { return };
                hits.fetch_add(1, Ordering::SeqCst);
                let auths = Arc::clone(&auths);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let auth = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Authorization: ").or_else(|| l.strip_prefix("authorization: ")))
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let host_hdr = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Host: ").or_else(|| l.strip_prefix("host: ")))
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    auths.lock().unwrap().push(auth.clone());
                    let body = format!("llm_ok host={host_hdr} echoed={auth}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Upstream-Auth: {auth}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
    }

    // Mock read-only data API on loopback (only GET/HEAD allowed via SentinelProxy).
    let ro_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ro_addr = ro_listener.local_addr().unwrap();
    {
        let hits = Arc::clone(&ro_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ro_listener.accept().await else { return };
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let body = "readonly_snapshot=ok";
                    let resp =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
    }

    // 1. Direct SentinelProxy egress isolation matrix:
    //    - Allow ONLY `127.0.0.1` (for loopback test upstreams) and `127.0.0.2` (read-only upstream).
    //    - Mark `127.0.0.2` read-only.
    //    - Block restricted example domains, internal gateways, IMDS 169.254.169.254, RFC1918 192.168.1.1 / 10.0.0.1, ULA fd00::1.
    let ro_proxy = SentinelProxy::bind(SentinelConfig {
        allowed_hosts: Some(vec!["127.0.0.1".into()]),
        read_only_hosts: vec!["127.0.0.1".into()],
        allow_private_for_tests: vec!["127.0.0.1/32".parse().unwrap()],
        ..SentinelConfig::default()
    })
    .await
    .unwrap();

    // GET to allowlisted read-only endpoint succeeds (200 OK).
    let ok_get = send_proxy_raw(
        ro_proxy.local_addr,
        &format!("GET http://{ro_addr}/v1/snapshot HTTP/1.1\r\nHost: {ro_addr}\r\n\r\n"),
    )
    .await;
    assert!(ok_get.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_get}");
    assert!(ok_get.ends_with("readonly_snapshot=ok"));
    assert_eq!(ro_hits.load(Ordering::SeqCst), 1);

    // POST / PUT / DELETE / CONNECT to read-only endpoint blocked with 403 EGRESS_BLOCKED!
    for method in ["POST", "PUT", "DELETE"] {
        let blocked_mut = send_proxy_raw(
            ro_proxy.local_addr,
            &format!("{method} http://{ro_addr}/v1/orders HTTP/1.1\r\nHost: {ro_addr}\r\n\r\n"),
        )
        .await;
        assert!(blocked_mut.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{method} must be blocked: {blocked_mut}");
        assert!(blocked_mut.contains("X-Swarm-Egress: blocked"));
    }
    let blocked_connect =
        send_proxy_raw(ro_proxy.local_addr, &format!("CONNECT {ro_addr} HTTP/1.1\r\nHost: {ro_addr}\r\n\r\n")).await;
    assert!(blocked_connect.starts_with("HTTP/1.1 403 Forbidden\r\n"), "CONNECT to read_only_host must be blocked");
    assert_eq!(ro_hits.load(Ordering::SeqCst), 1, "blocked mutations must never contact read-only upstream");

    // Verify absolute-form request with a spoofed Host header is canonicalized to the validated URL target!
    let canon_proxy = SentinelProxy::bind(SentinelConfig {
        allowed_hosts: Some(vec!["127.0.0.1".into()]),
        allow_private_for_tests: vec!["127.0.0.1/32".parse().unwrap()],
        ..SentinelConfig::default()
    })
    .await
    .unwrap();
    let spoofed_resp = send_proxy_raw(
        canon_proxy.local_addr,
        &format!("GET http://{llm_addr}/v1/models HTTP/1.1\r\nHost: evil-vhost.internal\r\n\r\n"),
    )
    .await;
    assert!(spoofed_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{spoofed_resp}");
    assert!(
        spoofed_resp.contains(&format!("host={llm_addr}")),
        "Host header must be canonicalized to validated authority, got: {spoofed_resp}"
    );
    assert!(!spoofed_resp.contains("evil-vhost.internal"));
    llm_auths.lock().unwrap().clear();
    canon_proxy.shutdown().await;

    // Strictly blocked destinations: restricted example domains, internal/worker gateways, service-routers, IMDS, RFC1918 LAN, IPv6 ULA!
    let blocked_targets = [
        "CONNECT internal-api.example.com:443 HTTP/1.1\r\nHost: internal-api.example.com:443\r\n\r\n",
        "GET http://paper-api.broker.example.com/v2/accounts HTTP/1.1\r\nHost: paper-api.broker.example.com\r\n\r\n",
        "GET http://api-gateway:8080/execute HTTP/1.1\r\nHost: api-gateway:8080\r\n\r\n",
        "GET http://acme-api-gateway/execute HTTP/1.1\r\nHost: acme-api-gateway\r\n\r\n",
        "CONNECT acme-api-gateway.svc.cluster.local:443 HTTP/1.1\r\nHost: acme-api-gateway.svc.cluster.local:443\r\n\r\n",
        "GET http://acme-worker-gateway/v1/send HTTP/1.1\r\nHost: acme-worker-gateway\r\n\r\n",
        "GET http://prod-service-router/v1/submit HTTP/1.1\r\nHost: prod-service-router\r\n\r\n",
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        "GET http://192.168.1.1/admin HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n",
        "CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1:443\r\n\r\n",
        "GET http://172.16.0.5/internal HTTP/1.1\r\nHost: 172.16.0.5\r\n\r\n",
        "GET http://[fd00::1]/secret HTTP/1.1\r\nHost: [fd00::1]\r\n\r\n",
        "GET http://[::ffff:169.254.169.254]/ HTTP/1.1\r\nHost: [::ffff:169.254.169.254]\r\n\r\n",
        "GET http://unlisted.example.org/ HTTP/1.1\r\nHost: unlisted.example.org\r\n\r\n",
    ];
    for req in blocked_targets {
        let resp = send_proxy_raw(ro_proxy.local_addr, req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "expected 403 for {req:?}, got {resp:?}");
        assert!(resp.contains("X-Swarm-Egress: blocked"));
    }
    ro_proxy.shutdown().await;

    // 2. Full agent-swarm-server Protobuf RPC + embedded SentinelProxy write-only AI secret redaction!
    let dir = tempfile::Builder::new().prefix("e2e-proxy").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut reg = HarnessRegistry::new();
    let probe_cmd = format!(
        r#"
set -e
if [ "$1" = "fail" ]; then
  printf 'fatal auth=%s leaked_token=sk-proj-0123456789abcdefghij\n' "$OPENAI_API_KEY" >&2
  exit 2
fi
printf 'sandbox_saw_key=%s\n' "$OPENAI_API_KEY"
python3 - "$HTTP_PROXY" "http://127.0.0.1:{llm_port}/v1/chat" "$OPENAI_API_KEY" << 'PY'
import sys, urllib.parse, http.client
proxy_url, target_url, key = sys.argv[1], sys.argv[2], sys.argv[3]
p = urllib.parse.urlparse(proxy_url)
t = urllib.parse.urlparse(target_url)
conn = http.client.HTTPConnection(p.hostname, p.port, timeout=10)
conn.request("POST", target_url, body=b'{{}}', headers={{"Host": t.netloc, "Authorization": f"Bearer {{key}}", "Connection": "close"}})
resp = conn.getresponse()
body = resp.read().decode("utf-8", "replace")
print(f"llm_status={{resp.status}} llm_body={{body}}")
PY
"#,
        llm_port = llm_addr.port()
    );
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "llm-probe",
        "/bin/sh",
        vec!["-c".into(), probe_cmd, "sh".into(), "{prompt}".into()],
    ))));
    let local = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sbx"))).unwrap());
    let auth_pool = Arc::new(AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("ai-slot-1", "custom:llm-probe", "svc", agent_swarm_core::PayerMode::ManagedApi)
                .with_env("OPENAI_API_KEY", real_ai_key),
        ],
    ));
    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(local)
        .auth_pool(auth_pool)
        .config(OrchestratorConfig {
            sentinel: OrchestratorSentinelConfig {
                enabled: true,
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                allowed_hosts: Some(vec!["127.0.0.1".into()]),
                allow_private_for_tests: vec!["127.0.0.1/32".parse().unwrap()],
                surrogate_hosts: BTreeMap::from([("OPENAI_API_KEY".into(), vec!["127.0.0.1".into()])]),
                ..OrchestratorSentinelConfig::default()
            },
            ..OrchestratorConfig::default()
        })
        .build()
        .unwrap();
    let base = serve_router(router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) })).await;
    let http = reqwest::Client::new();

    // (a) Successful LLM call via SentinelProxy: real key reaches upstream, NEVER leaks anywhere!
    let (st, raw) = rpc_submit(
        &http,
        &base,
        pb::TaskRequest { harness: Some(custom_harness("llm-probe")), prompt: "run".into(), ..Default::default() },
        true,
    )
    .await;
    assert_eq!(st, 200);
    let sub = pb::SubmitTaskResponse::decode(raw).unwrap();
    let res = sub.result.unwrap();
    assert!(res.output.contains("llm_status=200"), "output: {}", res.output);
    assert!(!res.output.contains(real_ai_key), "real AI key leaked in TaskResult!");
    assert!(!res.output.contains("swarm_sur_"), "surrogate token leaked in TaskResult!");
    assert!(res.output.contains(REDACTED));

    // Upstream LLM received the real swapped credential.
    let auths = llm_auths.lock().unwrap().clone();
    assert_eq!(auths, vec![format!("Bearer {real_ai_key}")]);

    // Check GetTask, StreamEvents, ExportCapsule, and QuotaStatus Protobuf RPCs -> ZERO secret leak!
    let task_snap_bytes = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/GetTask"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::GetTaskRequest { task_id: res.task_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&task_snap_bytes).contains(real_ai_key));
    assert!(!String::from_utf8_lossy(&task_snap_bytes).contains("swarm_sur_"));

    let events_bytes = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/StreamEvents"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::StreamEventsRequest { task_id: res.task_id.clone(), after_seq: 0 }.encode_to_vec())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&events_bytes).contains(real_ai_key));
    assert!(!String::from_utf8_lossy(&events_bytes).contains("swarm_sur_"));

    let cap_bytes = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/ExportCapsule"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::ExportCapsuleRequest { session_id: res.session_id.clone() }.encode_to_vec())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&cap_bytes).contains(real_ai_key));

    let quota_bytes = http
        .post(format!("{base}/agent_swarm.v1.AgentSwarmService/GetQuotaStatus"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", PROTOBUF_CONTENT_TYPE)
        .body(pb::GetQuotaStatusRequest {}.encode_to_vec())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&quota_bytes).contains(real_ai_key));

    // (b) Failing task printing secrets to stderr -> ApiError redacts BOTH surrogate & token pattern!
    let (err_st, err_raw) = rpc_submit(
        &http,
        &base,
        pb::TaskRequest { harness: Some(custom_harness("llm-probe")), prompt: "fail".into(), ..Default::default() },
        true,
    )
    .await;
    assert_eq!(err_st, 502);
    let err = pb::ApiError::decode(err_raw).unwrap();
    assert!(!err.message.contains(real_ai_key), "error leaked real key: {}", err.message);
    assert!(!err.message.contains("swarm_sur_"), "error leaked surrogate: {}", err.message);
    assert!(!err.message.contains("sk-proj-0123456789abcdefghij"), "error leaked token pattern: {}", err.message);
    assert!(err.message.contains(REDACTED));

    // Ensure EnvPolicy + HarnessKind + SessionPolicy types exercise cleanly without unused warnings.
    let _ = (
        EnvPolicy::ai_keys_only(),
        HarnessKind::AcpV1,
        IsolationMode::SharedSandbox,
        ReadOnlyMount { host_path: PathBuf::from("/skills"), guest_path: "/skills".into() },
        SessionPolicy::fresh_session(),
    );

    orch.shutdown(Duration::from_secs(2)).await;
}
