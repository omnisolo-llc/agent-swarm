//! OSS-benchmarked zero-mock Critical User Journey (CUJ) regression suite
//! against real TCP `agent-swarmd` HTTP servers, real local sandbox workers,
//! Cedar guardrails, and micro-USD budget ledgers.

use agent_swarm_core::PayerMode;
use agent_swarm_quota::{
    BudgetAction, BudgetScope, BudgetTracker, RateCard, TokenCounts, UsageLedger, check_token_budget,
};
use agent_swarm_sandbox::{AgentGuardScope, EnvPolicy, SandboxCedarGuard, is_forbidden_env_key};
use agent_swarm_server::config::DaemonConfig;
use agent_swarm_server::{AppState, router, validate_bind};
use futures::StreamExt;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "oss-cuj-bearer-token-0123456789";

async fn spawn_daemon(
    cfg_json: Value,
) -> (String, tempfile::TempDir, Arc<agent_swarm_orchestrator::SwarmOrchestrator>) {
    let dir = tempfile::Builder::new().prefix("agent-swarm-cuj").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut raw = cfg_json;
    raw["state_dir"] = json!(dir.path());
    let cfg: DaemonConfig = serde_json::from_value(raw).unwrap();
    let orch = cfg.build().await.unwrap();
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), dir, orch)
}

async fn read_sse_text(http: &reqwest::Client, url: &str) -> String {
    let resp = http.get(url).header("authorization", format!("Bearer {TOKEN}")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = String::new();
    let mut stream = resp.bytes_stream();
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(chunk) = stream.next().await {
            body.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
    })
    .await
    .expect("SSE stream completes within timeout");
    body
}

#[tokio::test]
async fn cuj_auth_headers_bind_validation_and_malformed_requests() {
    let loopback: SocketAddr = "127.0.0.1:7878".parse().unwrap();
    let remote: SocketAddr = "0.0.0.0:7878".parse().unwrap();
    assert!(validate_bind(&loopback, None, false).is_ok());
    assert!(validate_bind(&remote, Some("valid-long-token-01"), false).is_err());
    assert!(validate_bind(&remote, None, true).is_err());
    assert!(validate_bind(&loopback, Some("too-short"), false).is_err());
    assert!(validate_bind(&remote, Some("valid-long-token-01"), true).is_ok());

    let (base, _dir, orch) = spawn_daemon(json!({
        "harnesses": [{"type": "mock", "name": "echo"}],
        "warm_pools": [{"harness": "custom:echo", "tier": "local_process", "min_warm": 1, "max_slots": 2}]
    }))
    .await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    let unauth = http.get(format!("{base}/v1/pool/status")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(unauth.headers()["www-authenticate"], "Bearer");
    assert_eq!(unauth.headers()["x-content-type-options"], "nosniff");
    assert_eq!(unauth.headers()["cache-control"], "no-store");
    assert_eq!(unauth.headers()["x-frame-options"], "DENY");

    let unsupported = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .header("content-type", "text/csv")
        .body("a,b")
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported.status(), 415);

    let empty_prompt = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:echo", "prompt": "   "}))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_prompt.status(), 400);
    let err_json: Value = empty_prompt.json().await.unwrap();
    assert_eq!(err_json["error"]["code"], "INVALID_REQUEST");

    let bad_harness = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:unregistered", "prompt": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_harness.status(), 400);

    let bad_delegation_num = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "hi",
            "metadata": {"delegation_depth": "not-an-int", "max_delegation_depth": "2"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_delegation_num.status(), 400);

    let bad_delegation_depth = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "hi",
            "metadata": {"delegation_depth": "4", "max_delegation_depth": "2"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_delegation_depth.status(), 502);
    let depth_err: Value = bad_delegation_depth.json().await.unwrap();
    assert_eq!(depth_err["error"]["code"], "SANDBOX_ERROR");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn cuj_concurrent_dispatch_preserves_queued_first_order_and_backpressure_rollback() {
    let (base, _dir, orch) = spawn_daemon(json!({
        "max_concurrent": 1,
        "queue_capacity": 2,
        "harnesses": [{
            "type": "custom",
            "name": "slow-sh",
            "program": "/bin/sh",
            "args": ["-c", "sleep 0.25; echo ok:$1", "sh", "{prompt}"],
            "protocol": {"type": "one_shot"},
            "turn_timeout_ms": 10000,
            "cancel_grace_ms": 500
        }]
    }))
    .await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    let mut accepted_ids = Vec::new();
    let mut hit_queue_full = false;
    for i in 0..8 {
        let task_id = format!("tsk_burst_{i}");
        let resp = http
            .post(format!("{base}/v1/tasks"))
            .header("authorization", &auth)
            .json(&json!({
                "task_id": task_id,
                "harness": "custom:slow-sh",
                "prompt": format!("job-{i}")
            }))
            .send()
            .await
            .unwrap();
        if resp.status() == 202 {
            let body: Value = resp.json().await.unwrap();
            accepted_ids.push(body["task_id"].as_str().unwrap().to_owned());
        } else if resp.status() == 429 {
            let err: Value = resp.json().await.unwrap();
            assert_eq!(err["error"]["code"], "QUEUE_FULL");
            hit_queue_full = true;
            // Rejected task must never remain orphaned in orchestrator lookup.
            let ghost =
                http.get(format!("{base}/v1/tasks/{task_id}")).header("authorization", &auth).send().await.unwrap();
            assert_eq!(ghost.status(), 404);
        } else {
            panic!("unexpected status {} on burst submit", resp.status());
        }
    }
    assert!(hit_queue_full, "bursting max_concurrent=1 queue_capacity=2 must trigger QUEUE_FULL");
    assert!(!accepted_ids.is_empty());

    for tid in &accepted_ids {
        let sse = read_sse_text(&http, &format!("{base}/v1/tasks/{tid}/events")).await;
        let events: Vec<&str> = sse.lines().filter_map(|l| l.strip_prefix("event: ")).collect();
        assert_eq!(events.first().copied(), Some("queued"), "queued must precede dispatch on {tid}: {sse}");
        assert!(events.contains(&"routed"), "routed missing on {tid}: {sse}");
        assert_eq!(events.last().copied(), Some("finished"), "finished must terminate {tid}: {sse}");
        let ids: Vec<u64> = sse.lines().filter_map(|l| l.strip_prefix("id: ")).map(|v| v.parse().unwrap()).collect();
        assert!(ids.windows(2).all(|w| w[1] == w[0] + 1), "gapless SSE ids on {tid}: {ids:?}");
    }

    // Queue capacity recovers cleanly after drain.
    let recovered = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({"task_id": "tsk_after_drain", "harness": "custom:slow-sh", "prompt": "after-drain"}))
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), 200);
    let rec_json: Value = recovered.json().await.unwrap();
    assert_eq!(rec_json["status"], "completed");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn cuj_fence_conflict_capsule_failover_and_cancel_idempotency() {
    let (base, _dir, orch) = spawn_daemon(json!({
        "max_concurrent": 1,
        "queue_capacity": 8,
        "harnesses": [
            {"type": "mock", "name": "echo"},
            {
                "type": "custom",
                "name": "blocker",
                "program": "/bin/sh",
                "args": ["-c", "sleep 2; echo unblocked", "sh", "{prompt}"],
                "protocol": {"type": "one_shot"},
                "turn_timeout_ms": 10000,
                "cancel_grace_ms": 500
            }
        ],
        "warm_pools": [{"harness": "custom:echo", "tier": "local_process", "min_warm": 1, "max_slots": 2}]
    }))
    .await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    let first: Value = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:echo", "prompt": "remember papaya"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = first["session_id"].as_str().unwrap().to_owned();
    let fence = first["fence"].as_u64().unwrap();
    assert_eq!(orch.session_fence(&sid.clone().into()).map(|f| f.0), Some(fence));

    // Stale fence must fail closed with 409 STALE_FENCE.
    let stale_resp = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "recall",
            "policy": {"mode": "reuse_session", "session_id": sid, "expected_fence": fence + 99}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), 409);
    let stale_err: Value = stale_resp.json().await.unwrap();
    assert_eq!(stale_err["error"]["code"], "STALE_FENCE");

    // Matching fence succeeds on live session.
    let matched = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "recall",
            "policy": {"mode": "reuse_session", "session_id": sid, "expected_fence": fence}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(matched.status(), 200);
    let matched_json: Value = matched.json().await.unwrap();
    assert_eq!(matched_json["output"], "memory=papaya");

    // Close session, then recover via import_capsule_to_fresh.
    let closed: Value = http
        .delete(format!("{base}/v1/sessions/{sid}"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(closed["closed"], true);

    let recovered = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "recall",
            "policy": {
                "mode": "reuse_session",
                "session_id": sid,
                "on_missing": "import_capsule_to_fresh"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), 200);
    let recovered_json: Value = recovered.json().await.unwrap();
    let recovered_out = recovered_json["output"].as_str().unwrap();
    assert!(recovered_out.contains("[agent-swarm session capsule]"), "{recovered_out}");
    assert!(recovered_out.contains("memory=papaya"), "{recovered_out}");

    // Queue slow task + queued victim task, cancel queued victim before it runs.
    let holder = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:blocker", "prompt": "hold"}))
        .send()
        .await
        .unwrap();
    assert_eq!(holder.status(), 202);
    let victim: Value = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:blocker", "prompt": "cancel-me"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let victim_id = victim["task_id"].as_str().unwrap().to_owned();

    let c1: Value = http
        .post(format!("{base}/v1/tasks/{victim_id}/cancel"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c1["cancelled"], true);

    let c2: Value = http
        .post(format!("{base}/v1/tasks/{victim_id}/cancel"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c2["cancelled"], false);

    let sse = read_sse_text(&http, &format!("{base}/v1/tasks/{victim_id}/events")).await;
    assert!(sse.contains("event: finished"), "{sse}");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn cuj_tenant_budget_isolation_cedar_and_env_guardrails() {
    let (base, _dir, orch) = spawn_daemon(json!({
        "harnesses": [{"type": "mock", "name": "echo"}],
        "budgets": [{"tenant": "tenant-capped", "payer": "managed_api", "micro_usd": 50}]
    }))
    .await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    let denied = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "over-budget",
            "tenant_id": "tenant-capped",
            "budget_micro_usd": 200
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 402);
    let err: Value = denied.json().await.unwrap();
    assert_eq!(err["error"]["code"], "BUDGET_EXCEEDED");

    let other_tenant = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "ok-tenant",
            "tenant_id": "tenant-unrestricted",
            "budget_micro_usd": 200
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(other_tenant.status(), 200);

    let quota: Value = http
        .get(format!("{base}/v1/quota/status"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let capped_row =
        quota["ledger"].as_array().unwrap().iter().find(|row| row["scope"]["tenant"] == "tenant-capped").unwrap();
    assert_eq!(capped_row["reserved_micro_usd"], 0);
    assert_eq!(capped_row["remaining_micro_usd"], 50);

    // Token budget threshold progression & RateCard ceiling math (no double-billing cached input).
    assert_eq!(check_token_budget(69, 100, 70.0, 85.0).action, BudgetAction::Continue);
    assert_eq!(check_token_budget(70, 100, 70.0, 85.0).action, BudgetAction::Warn);
    assert_eq!(check_token_budget(85, 100, 70.0, 85.0).action, BudgetAction::Compress);
    assert_eq!(check_token_budget(100, 100, 70.0, 85.0).action, BudgetAction::Stop);

    let mut tracker = BudgetTracker { max_tokens: 1_000, max_turns: 3, max_cost_micro_usd: 500, ..Default::default() };
    let _ = &mut tracker;
    let card = RateCard {
        revision: "2026-01".into(),
        input_micros_per_million: 2_000_000,
        output_micros_per_million: 4_000_000,
        cached_input_micros_per_million: 200_000,
    };
    let micros = card.cost(&TokenCounts { input_tokens: 1_000, output_tokens: 500, cached_input_tokens: 1_200 });
    assert_eq!(micros, 2_200); // cached clamped to input=1_000 -> 1_000*0.2 + 500*4.0 = 2_200

    let ledger = UsageLedger::new();
    let scope = BudgetScope::new("tenant-a", PayerMode::ManagedApi);
    ledger.set_budget(scope.clone(), 500);
    assert!(ledger.reserve(&scope, 501).is_err());

    // Cedar cross-tenant + delegation fail-closed + EnvPolicy scrubbing.
    let cedar = SandboxCedarGuard::new("permit(principal, action, resource);").unwrap();
    let worker = AgentGuardScope {
        agent_id: "worker-1".into(),
        tenant_id: "tenant-a".into(),
        workspace_id: "ws-1".into(),
        delegation_depth: 2,
        max_delegation_depth: 2,
        shell_enabled: true,
        network_enabled: true,
    };
    assert!(cedar.check_delegation(&worker, "ses-1", "tenant-a", "ws-1", 2, 2, 3).is_err());
    assert!(cedar.check_tool(&worker, "tenant-b", "ws-1", "read", false, false).is_err());

    assert!(is_forbidden_env_key("DOCKER_HOST", &[]));
    assert!(is_forbidden_env_key("KUBECONFIG", &[]));
    let mut raw_env = BTreeMap::new();
    raw_env.insert("OPENAI_API_KEY".into(), "sk-canary-env-123456".into());
    raw_env.insert("DATABASE_URL".into(), "postgres://example.com/db".into());
    raw_env.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-canary".into());
    let clean_env = EnvPolicy::ai_keys_only().sanitize(&raw_env).unwrap();
    assert_eq!(clean_env.keys().cloned().collect::<Vec<_>>(), vec!["OPENAI_API_KEY"]);

    orch.shutdown(Duration::from_secs(2)).await;
}
