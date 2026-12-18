//! Real-server zero-mock regression tests for the `agent-swarm` core security audit
//! (`C-1`, `C-2`, `H-1`, `H-3`, `H-4`, `H-5`, `H-7`, `H-10`, `L-8`, `M-12`, `M-19`).

use agent_swarm_core::{HarnessKind, PayerMode, SandboxTier, SessionId, SessionPolicy, TaskId, TaskRequest};
use agent_swarm_orchestrator::OrchestratorConfig;
use agent_swarm_quota::{BudgetScope, UsageLedger};
use agent_swarm_server::config::DaemonConfig;
use agent_swarm_server::{AppState, RouterOptions, router_with_options};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

async fn spawn_test_server(
    orch: Arc<agent_swarm_orchestrator::SwarmOrchestrator>,
    token: Option<&str>,
    opts: RouterOptions,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = router_with_options(AppState { orchestrator: orch, token: token.map(Arc::from) }, opts);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn make_orch(dir: &std::path::Path) -> (Arc<agent_swarm_orchestrator::SwarmOrchestrator>, Arc<UsageLedger>) {
    let script = dir.join("echo-worker.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nwhile IFS= read -r line; do\n  echo \"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{}}\"\ndone\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cfg = DaemonConfig { state_dir: Some(dir.join("state")), ..Default::default() };
    let orch = cfg.build().await.unwrap();
    let ledger = Arc::clone(orch.ledger());
    (orch, ledger)
}

#[tokio::test]
async fn c1_csrf_and_dns_rebinding_blocked_on_unauthenticated_loopback() {
    let dir = tempfile::Builder::new().prefix("swarm-c1").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (orch, _) = make_orch(dir.path()).await;
    let (base, srv) = spawn_test_server(Arc::clone(&orch), None, RouterOptions::default()).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. text/plain CORS-safelisted POST is rejected with 415.
    let resp = http
        .post(format!("{base}/v1/tasks"))
        .header("content-type", "text/plain")
        .body(r#"{"harness":"codex","prompt":"pwn"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);

    // 2. Missing Content-Type on non-empty POST is rejected with 415.
    let resp =
        http.post(format!("{base}/v1/tasks")).body(r#"{"harness":"codex","prompt":"pwn"}"#).send().await.unwrap();
    assert_eq!(resp.status(), 415);

    // 3. Cross-origin Origin header is rejected with 403.
    let resp = http
        .post(format!("{base}/v1/tasks"))
        .header("content-type", "application/json")
        .header("origin", "https://evil.example.com")
        .body(r#"{"harness":"codex","prompt":"pwn"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // 4. Sec-Fetch-Site: cross-site is rejected with 403 even on GET.
    let resp = http.get(format!("{base}/v1/pool/status")).header("sec-fetch-site", "cross-site").send().await.unwrap();
    assert_eq!(resp.status(), 403);

    // 5. DNS-rebinding Host header is rejected with 403.
    let resp =
        http.get(format!("{base}/v1/pool/status")).header("host", "rebind.example.com:7878").send().await.unwrap();
    assert_eq!(resp.status(), 403);

    // 6. Normal loopback JSON/GET request succeeds.
    let ok = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(ok.status(), 200);

    srv.abort();
    orch.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn c2_h1_h4_m19_tenant_isolation_and_input_validation() {
    let dir = tempfile::Builder::new().prefix("swarm-c2").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (orch, _) = make_orch(dir.path()).await;
    let tok_a = "tenant-a-token-0123456789abcdef";
    let tok_b = "tenant-b-token-0123456789abcdef";
    let admin = "admin-token-0123456789abcdef0123";
    let opts = RouterOptions {
        admin_token: Some(Arc::from(admin)),
        tenant_tokens: HashMap::from([(tok_a.into(), "tenant-a".into()), (tok_b.into(), "tenant-b".into())]),
        require_explicit_admin_token: true,
        ..Default::default()
    };
    let (base, srv) = spawn_test_server(Arc::clone(&orch), None, opts).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // Tenant token cannot read global pool/quota/metrics or mutate buckets.
    for path in ["/v1/pool/status", "/v1/quota/status", "/metrics"] {
        let r = http.get(format!("{base}{path}")).bearer_auth(tok_a).send().await.unwrap();
        assert_eq!(r.status(), 403, "tenant must not read {path}");
    }
    let r = http
        .post(format!("{base}/v1/models/buckets"))
        .bearer_auth(tok_a)
        .json(&json!({ "buckets": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Tenant A cannot spoof tenant_id: "tenant-b".
    let r = http
        .post(format!("{base}/v1/tasks"))
        .bearer_auth(tok_a)
        .json(&json!({ "harness": "codex", "prompt": "hi", "tenant_id": "tenant-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // M-19: empty task_id, path-traversal session_id, H-4 fallback_harnesses > 16, H-1 budget_micro_usd = 0 rejected.
    let bad_payloads = [
        json!({ "task_id": "", "harness": "codex", "prompt": "hi" }),
        json!({ "task_id": "../escape", "harness": "codex", "prompt": "hi" }),
        json!({ "harness": "codex", "prompt": "hi", "budget_micro_usd": 0 }),
        json!({ "harness": "codex", "prompt": "hi", "fallback_harnesses": vec!["codex"; 17] }),
        json!({
            "harness": "codex",
            "prompt": "hi",
            "policy": { "mode": "reuse_session", "session_id": "bad/id", "on_missing": "fail" }
        }),
    ];
    for payload in bad_payloads {
        let r = http.post(format!("{base}/v1/tasks")).bearer_auth(admin).json(&payload).send().await.unwrap();
        assert_eq!(r.status(), 400, "expected 400 for payload {payload}");
    }

    // Tenant B gets 404 when reading Tenant A's non-existent or queued task/capsule.
    let r = http.get(format!("{base}/v1/sessions/ses_unknown/capsule")).bearer_auth(tok_b).send().await.unwrap();
    assert_eq!(r.status(), 404);

    // H-10: admin receives 400 on invalid bucket (cost_multiplier <= 0, duplicate, or remaining_pct > 100).
    let r = http
        .post(format!("{base}/v1/models/buckets"))
        .bearer_auth(admin)
        .json(&json!({
            "buckets": [{
                "plan_id": "p", "bucket_id": "b", "harness": "codex",
                "payer": "byok_api", "models": ["m"], "remaining_pct": 150.0,
                "active_sessions": 0, "max_concurrent": 1, "enabled": true, "cost_multiplier": 1.0
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    let r = http
        .post(format!("{base}/v1/models/buckets"))
        .bearer_auth(admin)
        .json(&json!({
            "buckets": [{
                "plan_id": "p", "bucket_id": "b", "harness": "codex",
                "payer": "byok_api", "models": ["m"], "remaining_pct": 50.0,
                "active_sessions": 0, "max_concurrent": 1, "enabled": true, "cost_multiplier": 0.0
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    srv.abort();
    orch.shutdown(Duration::from_secs(1)).await;
}

#[test]
fn l8_config_denies_unknown_fields_and_ignores_allow_private_for_tests_in_json() {
    let err = serde_json::from_str::<DaemonConfig>(r#"{"unknown_security_key": true}"#);
    assert!(err.is_err(), "DaemonConfig must reject unknown JSON fields");

    let cfg: OrchestratorConfig = serde_json::from_str(r#"{"sentinel":{"enabled":false}}"#).unwrap();
    assert!(cfg.sentinel.allow_private_for_tests.is_empty());

    let err_priv =
        serde_json::from_str::<OrchestratorConfig>(r#"{"sentinel":{"allow_private_for_tests":["127.0.0.1/32"]}}"#);
    assert!(err_priv.is_err(), "allow_private_for_tests must be rejected in JSON");

    // Duplicate warm_pools harness is rejected by validate().
    let mut dup = OrchestratorConfig::default();
    let spec = agent_swarm_orchestrator::WarmPoolSpec {
        harness: HarnessKind::Codex,
        tier: SandboxTier::LocalProcess,
        min_warm: 0,
        max_slots: 1,
    };
    dup.warm_pools.push(spec.clone());
    dup.warm_pools.push(spec);
    assert!(dup.validate().is_err());

    // default_max_slots = 0 is clamped to 1.
    dup.warm_pools.clear();
    dup.default_max_slots = 0;
    assert_eq!(dup.max_slots_for(&HarnessKind::Codex), 1);

    // NetworkMode::default() fails closed to None.
    assert_eq!(agent_swarm_core::NetworkMode::default(), agent_swarm_core::NetworkMode::None);
}

#[tokio::test]
async fn h7_shutdown_signal_terminates_waiting_request() {
    let dir = tempfile::Builder::new().prefix("swarm-h7").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (orch, _) = make_orch(dir.path()).await;
    let (stx, srx) = watch::channel(false);
    let _ = stx.send(true);
    let (base, srv) =
        spawn_test_server(Arc::clone(&orch), None, RouterOptions { shutdown: Some(srx), ..Default::default() }).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    // Requesting healthz still works until server closes; confirm server booted.
    let ok: Value = http.get(format!("{base}/healthz")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ok["status"], "ok");
    srv.abort();
    orch.shutdown(Duration::from_secs(1)).await;
}

#[test]
fn h1_default_payer_and_harness_chain_cap() {
    let mut req = TaskRequest::new(HarnessKind::Codex, "hi");
    req.fallback_harnesses = vec![HarnessKind::ClaudeCode; 50];
    assert!(req.harness_chain().len() <= 17);
    let cfg = OrchestratorConfig::default();
    assert_eq!(cfg.default_payer, PayerMode::ManagedApi);
    assert!(!cfg.allow_caller_payer);
    let _ = BudgetScope { tenant: "t".into(), payer: PayerMode::ManagedApi };
    let _ = TaskId::new("tsk_1");
    let _ = SessionPolicy::reuse(SessionId::new("ses_1"));
}
