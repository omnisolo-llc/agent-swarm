//! HTTP/SSE end-to-end test against a real `agent-swarmd` router on a TCP socket.

use agent_swarm_server::config::DaemonConfig;
use agent_swarm_server::{AppState, router};
use futures::StreamExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "test-token-0123456789";

async fn spawn_server() -> (String, tempfile::TempDir, Arc<agent_swarm_orchestrator::SwarmOrchestrator>) {
    let dir = tempfile::Builder::new().prefix("agent-swarmd-it").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [{"type": "mock", "name": "echo"}],
        "warm_pools": [{"harness": "custom:echo", "tier": "local_process", "min_warm": 1, "max_slots": 2}],
        "budgets": [{"tenant": "capped", "payer": "managed_api", "micro_usd": 1}]
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), dir, orch)
}

#[tokio::test]
async fn http_sse_end_to_end() {
    let (base, _dir, orch) = spawn_server().await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    // /healthz is public.
    let health: Value = http.get(format!("{base}/healthz")).send().await.unwrap().json().await.unwrap();
    assert_eq!(health["status"], "ok");

    // Everything else requires the bearer token.
    let unauth = http.get(format!("{base}/v1/pool/status")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(unauth.headers()["x-content-type-options"], "nosniff");
    let wrong = http.get(format!("{base}/metrics")).header("authorization", "Bearer nope").send().await.unwrap();
    assert_eq!(wrong.status(), 401);

    // Synchronous submit (wait=true) returns the TaskResult.
    let resp = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:echo", "prompt": "remember mango"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let first: Value = resp.json().await.unwrap();
    assert_eq!(first["output"], "stored");
    assert_eq!(first["status"], "completed");
    let session_id = first["session_id"].as_str().unwrap().to_owned();

    // Async submit + SSE stream on a reused session.
    let accepted: Value = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:echo",
            "prompt": "recall",
            "policy": {"mode": "reuse_session", "session_id": session_id}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_id = accepted["task_id"].as_str().unwrap().to_owned();
    let events_url = format!("{base}{}", accepted["events_url"].as_str().unwrap());
    let sse = http.get(&events_url).header("authorization", &auth).send().await.unwrap();
    assert_eq!(sse.status(), 200);
    assert!(sse.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut body = String::new();
    let mut stream = sse.bytes_stream();
    let read = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(chunk) = stream.next().await {
            body.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
    });
    read.await.expect("SSE stream closes after the finished event");
    assert!(body.contains("event: queued"));
    assert!(body.contains("event: routed"));
    assert!(body.contains("event: agent_message_chunk"));
    assert!(body.contains("memory=mango"));
    assert!(body.contains("event: finished"));
    let ids: Vec<u64> = body.lines().filter_map(|l| l.strip_prefix("id: ")).map(|v| v.parse().unwrap()).collect();
    assert!(ids.windows(2).all(|w| w[1] == w[0] + 1), "gapless monotonic SSE ids: {ids:?}");

    // Resume with Last-Event-ID replays only newer frames.
    let resumed = http
        .get(&events_url)
        .header("authorization", &auth)
        .header("last-event-id", (ids.len() as u64 - 1).to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(resumed.lines().filter(|l| l.starts_with("id: ")).count(), 1);
    assert!(resumed.contains("event: finished"));

    // Task status.
    let status: Value = http
        .get(format!("{base}/v1/tasks/{task_id}"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["result"]["output"], "memory=mango");

    // Capsule export.
    let capsule: Value = http
        .get(format!("{base}/v1/sessions/{session_id}/capsule"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(capsule["turns"].as_array().unwrap().len(), 4);

    // Typed errors.
    let missing = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:echo", "prompt": "x", "policy": {"mode": "reuse_session", "session_id": "nope"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    let err: Value = missing.json().await.unwrap();
    assert_eq!(err["error"]["code"], "SESSION_NOT_FOUND");
    let budget = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({"harness": "custom:echo", "prompt": "x", "tenant_id": "capped", "budget_micro_usd": 100}))
        .send()
        .await
        .unwrap();
    assert_eq!(budget.status(), 402);
    let missing_ct =
        http.post(format!("{base}/v1/tasks")).header("authorization", &auth).body("{not json").send().await.unwrap();
    assert_eq!(missing_ct.status(), 415);
    let bad = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);

    // Pool + quota status, metrics.
    let pool: Value = http
        .get(format!("{base}/v1/pool/status"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!pool["slots"].as_array().unwrap().is_empty());
    assert_eq!(pool["live_sessions"], 1);
    let quota: Value = http
        .get(format!("{base}/v1/quota/status"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(quota["ledger"].as_array().is_some());
    assert!(quota["auth_slots"].as_array().is_some());
    let metrics = http.get(format!("{base}/metrics")).header("authorization", &auth).send().await.unwrap();
    assert_eq!(metrics.status(), 200);
    let text = metrics.text().await.unwrap();
    assert!(text.contains("agent_swarm_tasks_submitted_total"));
    assert!(text.contains("agent_swarm_live_sessions"));

    // Session cancel (idle -> false) and close.
    let c: Value = http
        .post(format!("{base}/v1/sessions/{session_id}/cancel"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c["cancelled"], false);
    let d: Value = http
        .delete(format!("{base}/v1/sessions/{session_id}"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(d["closed"], true);
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn canary_secrets_never_leak_over_http_sse_or_capsule() {
    let canary_key = "sk-canary-http-e2e-9876543210abcd";
    let dir = tempfile::Builder::new().prefix("agent-swarmd-leak").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [
            {
                "type": "custom",
                "name": "secret-probe",
                "program": "/bin/sh",
                "args": [
                    "-c",
                    "if [ \"$1\" = \"fail\" ]; then echo \"fail secret=$OPENAI_API_KEY\" >&2; exit 2; fi; echo \"stdout secret=$OPENAI_API_KEY\""
                    , "sh", "{prompt}"
                ],
                "protocol": {"type": "one_shot"},
                "env": {"CFG_SECRET": canary_key},
                "turn_timeout_ms": 10000,
                "cancel_grace_ms": 500
            }
        ]
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    // 1. Async task + SSE + task snapshot + capsule must never contain canary.
    let accepted: Value = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:secret-probe",
            "prompt": "emit",
            "env": {"OPENAI_API_KEY": canary_key}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_id = accepted["task_id"].as_str().unwrap().to_owned();
    let sse = http
        .get(format!("{base}/v1/tasks/{task_id}/events"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!sse.contains(canary_key), "SSE leaked secret: {sse}");
    assert!(sse.contains("[REDACTED]"));

    let snap_text = http
        .get(format!("{base}/v1/tasks/{task_id}"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!snap_text.contains(canary_key));
    let snap: Value = serde_json::from_str(&snap_text).unwrap();
    let session_id = snap["session_id"].as_str().unwrap();

    let cap_text = http
        .get(format!("{base}/v1/sessions/{session_id}/capsule"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!cap_text.contains(canary_key));

    // 2. Failing task error JSON must never contain canary.
    let err_resp = http
        .post(format!("{base}/v1/tasks?wait=true"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:secret-probe",
            "prompt": "fail",
            "env": {"OPENAI_API_KEY": canary_key}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(err_resp.status(), 502);
    let err_body = err_resp.text().await.unwrap();
    assert!(!err_body.contains(canary_key), "HTTP error leaked secret: {err_body}");
    assert!(err_body.contains("[REDACTED]"));

    orch.shutdown(Duration::from_secs(2)).await;
}
