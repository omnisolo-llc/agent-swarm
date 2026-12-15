//! Zero-mock server security, config wiring, and SSE lag-recovery tests.

use agent_swarm_harnesses::custom::DEFAULT_DONE_MARKER;
use agent_swarm_server::config::{DaemonConfig, HarnessEntry};
use agent_swarm_server::{AppState, router, token_matches, validate_bind};
use axum::http::HeaderValue;
use futures::StreamExt;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn write_worker_script(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("worker.sh");
    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    "gated_burst "*)
      rest="${{line#gated_burst }}"
      gate="${{rest%% *}}"
      n="${{rest#* }}"
      while [ ! -f "$gate" ]; do
        sleep 0.02
      done
      i=0
      while [ "$i" -lt "$n" ]; do
        echo "chunk-$i"
        i=$((i + 1))
      done
      ;;
    *)
      echo "ok"
      ;;
  esac
  printf '%s\n' '{DEFAULT_DONE_MARKER}'
done
"#
    );
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[tokio::test]
async fn daemon_config_wires_all_new_orchestrator_limits_and_clamps_default_timeout() {
    let dir = tempfile::Builder::new().prefix("r6a-cfg").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_worker_script(dir.path());
    let custom =
        serde_json::to_value(HarnessEntry::Custom(agent_swarm_harnesses::custom::CustomCliConfig::line_delimited(
            "worker",
            "/bin/sh",
            vec![script.to_string_lossy().into_owned()],
        )))
        .unwrap();

    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [custom],
        "warm_pools": [{"harness": "custom:worker", "tier": "local_process", "min_warm": 0, "max_slots": 3}],
        "default_max_slots": 12,
        "session_idle_ttl_ms": 45_000,
        "max_dedicated_sandboxes": 5,
        "slot_wait_timeout_ms": 7_500,
        "default_task_timeout_ms": 99_000,
        "max_task_timeout_ms": 50_000,
        "task_event_capacity": 512,
        "max_event_bytes": 131_072,
        "finished_task_retention": 42,
        "capsule_retention": 19
    }))
    .unwrap();

    let orch = cfg.build().await.unwrap();
    let oc = orch.config();
    assert_eq!(oc.default_max_slots, 12);
    assert_eq!(oc.session_idle_ttl_ms, 45_000);
    assert_eq!(oc.max_dedicated_sandboxes, 5);
    assert_eq!(oc.slot_wait_timeout_ms, 7_500);
    assert_eq!(oc.max_task_timeout_ms, 50_000);
    assert_eq!(oc.default_task_timeout_ms, 50_000, "default_task_timeout_ms must clamp to max_task_timeout_ms");
    assert_eq!(oc.task_event_capacity, 512);
    assert_eq!(oc.max_event_bytes, 131_072);
    assert_eq!(oc.finished_task_retention, 42);
    assert_eq!(oc.capsule_retention, 19);
    orch.shutdown(Duration::from_secs(2)).await;
}

#[test]
fn token_matches_rejects_padding_control_chars_and_blank_expected_tokens() {
    let valid = HeaderValue::from_static("Bearer secret-token-123");
    assert!(token_matches("secret-token-123", Some(&valid)));

    let extra_space = HeaderValue::from_static("Bearer  secret-token-123");
    let trailing_space = HeaderValue::from_static("Bearer secret-token-123 ");
    let tab_padded = HeaderValue::from_static("Bearer\tsecret-token-123");
    assert!(!token_matches("secret-token-123", Some(&extra_space)));
    assert!(!token_matches("secret-token-123", Some(&trailing_space)));
    assert!(!token_matches("secret-token-123", Some(&tab_padded)));

    // Fail closed when expected token is empty, whitespace-padded, or contains control chars.
    assert!(!token_matches("", Some(&HeaderValue::from_static("Bearer "))));
    assert!(!token_matches("   ", Some(&HeaderValue::from_static("Bearer    "))));
    assert!(!token_matches(" secret", Some(&HeaderValue::from_static("Bearer  secret"))));
    assert!(!token_matches("sec\nret", Some(&HeaderValue::from_static("Bearer secret"))));

    // `validate_bind` also rejects whitespace-only, padded, and control-char tokens.
    let lo: std::net::SocketAddr = "127.0.0.1:7878".parse().unwrap();
    let any: std::net::SocketAddr = "0.0.0.0:7878".parse().unwrap();
    assert!(validate_bind(&lo, Some("                "), false).is_err());
    assert!(validate_bind(&lo, Some(" 0123456789abcdef"), false).is_err());
    assert!(validate_bind(&any, Some("0123456789abcdef\n"), true).is_err());
    assert!(validate_bind(&any, Some("0123456789abcdef"), true).is_ok());
}

#[tokio::test]
async fn http_auth_rejects_duplicate_authorization_headers_and_padded_tokens() {
    let dir = tempfile::Builder::new().prefix("r6a-auth").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": []
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    let token = "strict-bearer-token-999";
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(token)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let url = format!("http://{addr}/v1/pool/status");

    let ok = http.get(&url).header("authorization", format!("Bearer {token}")).send().await.unwrap();
    assert_eq!(ok.status(), 200);

    let padded = http.get(&url).header("authorization", format!("Bearer  {token}")).send().await.unwrap();
    assert_eq!(padded.status(), 401);

    let dup = http
        .get(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), 401, "duplicate Authorization headers must be rejected");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn sse_stream_recovers_after_broadcast_lag_and_terminates_cleanly() {
    let dir = tempfile::Builder::new().prefix("r6a-sse").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_worker_script(dir.path());
    let custom =
        serde_json::to_value(HarnessEntry::Custom(agent_swarm_harnesses::custom::CustomCliConfig::line_delimited(
            "worker",
            "/bin/sh",
            vec![script.to_string_lossy().into_owned()],
        )))
        .unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [custom],
        "warm_pools": [{"harness": "custom:worker", "tier": "local_process", "min_warm": 1, "max_slots": 2}],
        "task_event_capacity": 2048,
        "max_event_bytes": 1048576
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    orch.warm_up().await.unwrap();
    let token = "sse-lag-token-012345";
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(token)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");
    let auth = format!("Bearer {token}");

    let gate = dir.path().join("sse.gate");
    let accepted: Value = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:worker",
            "prompt": format!("gated_burst {} 7000", gate.display())
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_id = agent_swarm_core::TaskId::new(accepted["task_id"].as_str().unwrap());
    let events_url = format!("{base}{}", accepted["events_url"].as_str().unwrap());

    // Open the SSE response (subscribing the 1024-capacity broadcast receiver),
    // release the burst so >1300 chunks + terminal `finished` overflow it,
    // wait for completion, and then drain the HTTP body.
    let resp = http.get(&events_url).header("authorization", &auth).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    std::fs::write(&gate, "go").unwrap();
    orch.task_handle(&task_id).unwrap().wait().await.unwrap();

    let mut body = String::new();
    let mut stream = resp.bytes_stream();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = stream.next().await {
            body.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
    })
    .await
    .expect("SSE stream must recover from RecvError::Lagged and close cleanly after finish");

    assert!(body.contains("event: finished"), "recovered SSE stream must still deliver terminal finished event");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn sse_stream_emits_gap_marker_when_lag_exceeds_replay_capacity() {
    let dir = tempfile::Builder::new().prefix("r6a-sse-gap").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_worker_script(dir.path());
    let custom =
        serde_json::to_value(HarnessEntry::Custom(agent_swarm_harnesses::custom::CustomCliConfig::line_delimited(
            "worker",
            "/bin/sh",
            vec![script.to_string_lossy().into_owned()],
        )))
        .unwrap();
    let cfg: DaemonConfig = serde_json::from_value(json!({
        "state_dir": dir.path(),
        "harnesses": [custom],
        "warm_pools": [{"harness": "custom:worker", "tier": "local_process", "min_warm": 1, "max_slots": 2}],
        "task_event_capacity": 16,
        "max_event_bytes": 1048576
    }))
    .unwrap();
    let orch = cfg.build().await.unwrap();
    orch.warm_up().await.unwrap();
    let token = "sse-gap-token-012345";
    let app = router(AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(token)) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");
    let auth = format!("Bearer {token}");

    let gate = dir.path().join("sse_gap.gate");
    let accepted: Value = http
        .post(format!("{base}/v1/tasks"))
        .header("authorization", &auth)
        .json(&json!({
            "harness": "custom:worker",
            "prompt": format!("gated_burst {} 7000", gate.display())
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_id = agent_swarm_core::TaskId::new(accepted["task_id"].as_str().unwrap());
    let events_url = format!("{base}{}", accepted["events_url"].as_str().unwrap());

    std::fs::write(&gate, "go").unwrap();
    orch.task_handle(&task_id).unwrap().wait().await.unwrap();

    let resp = http.get(&events_url).header("authorization", &auth).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    let mut body = String::new();
    let mut stream = resp.bytes_stream();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = stream.next().await {
            body.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
    })
    .await
    .expect("SSE stream must deliver gap marker and close cleanly");

    assert!(
        body.contains("event_buffer_gap: skipped"),
        "SSE recovery with evicted replay must emit gap marker: {body}"
    );
    assert!(body.contains("event: finished"));
    orch.shutdown(Duration::from_secs(2)).await;
}
