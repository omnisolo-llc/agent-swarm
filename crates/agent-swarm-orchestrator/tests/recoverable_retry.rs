//! Real end-to-end integration tests for bounded automatic task retries on
//! recoverable failures in `SwarmOrchestrator`.

use agent_swarm_core::{HarnessKind, SandboxTier, SessionPolicy, SwarmEventKind, TaskRequest};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, TaskRetryPolicy, WarmPoolSpec};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn build_orchestrator(
    dir: &Path,
    driver_name: &str,
    shell_body: &str,
    task_retry: TaskRetryPolicy,
) -> Arc<SwarmOrchestrator> {
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        driver_name,
        "/bin/sh",
        vec!["-c".into(), shell_body.into(), "sh".into(), "{prompt}".into()],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.join("sandboxes"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::Custom(driver_name.into()),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 2,
        }],
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 30_000,
        task_retry,
        ..OrchestratorConfig::default()
    };
    SwarmOrchestrator::builder().registry(registry).provider(provider).config(cfg).build().unwrap()
}

#[tokio::test]
async fn recoverable_503_retries_with_backoff_and_succeeds() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-retry").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let counter = dir.path().join("attempts.txt");
    let script = format!(
        "c=$(cat '{p}' 2>/dev/null || echo 0); c=$((c+1)); echo \"$c\" > '{p}'; \
         if [ \"$c\" -le 2 ]; then echo 'HTTP 503 Service Unavailable: No capacity available' >&2; exit 1; fi; \
         echo \"recovered attempt=$c prompt=$1\"",
        p = counter.display()
    );
    let policy = TaskRetryPolicy {
        max_retries: 2,
        base_delay_ms: 50,
        max_delay_ms: 200,
        total_budget_ms: 5_000,
        min_remaining_ms: 500,
    };
    let orch = build_orchestrator(dir.path(), "flaky", &script, policy);

    let mut req =
        TaskRequest::new(HarnessKind::Custom("flaky".into()), "hello").with_policy(SessionPolicy::fresh_session());
    req.timeout_ms = Some(10_000);
    let handle = orch.submit(req).unwrap();
    let result = handle.wait().await.unwrap();
    assert!(result.output.contains("recovered attempt=3 prompt=hello"), "unexpected output: {}", result.output);

    let attempts: u32 = std::fs::read_to_string(&counter).unwrap().trim().parse().unwrap();
    assert_eq!(attempts, 3, "expected 1 initial attempt + 2 retries");

    let (events, _) = handle.subscribe(0);
    let retry_logs: Vec<_> = events
        .iter()
        .filter(|e| matches!(&e.kind, SwarmEventKind::Log { level, message } if level == "warn" && message.contains("retrying attempt")))
        .collect();
    assert_eq!(retry_logs.len(), 2, "expected 2 retry warning log events, got {retry_logs:?}");

    let metrics = orch.render_metrics();
    assert!(
        metrics.contains("agent_swarm_task_retries_total{code=\"HARNESS_ERROR\"} 2"),
        "missing retry counter in metrics:\n{metrics}"
    );

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn recoverable_error_stops_at_max_retries_limit() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-retry-cap").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let counter = dir.path().join("attempts.txt");
    let script = format!(
        "c=$(cat '{p}' 2>/dev/null || echo 0); c=$((c+1)); echo \"$c\" > '{p}'; \
         echo 'HTTP 503 Service Unavailable: upstream overloaded' >&2; exit 1",
        p = counter.display()
    );
    let policy = TaskRetryPolicy {
        max_retries: 2,
        base_delay_ms: 40,
        max_delay_ms: 100,
        total_budget_ms: 5_000,
        min_remaining_ms: 500,
    };
    let orch = build_orchestrator(dir.path(), "always503", &script, policy);

    let mut req =
        TaskRequest::new(HarnessKind::Custom("always503".into()), "hello").with_policy(SessionPolicy::fresh_session());
    req.timeout_ms = Some(10_000);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "HARNESS_ERROR");

    let attempts: u32 = std::fs::read_to_string(&counter).unwrap().trim().parse().unwrap();
    assert_eq!(attempts, 3, "must stop after 1 initial attempt + max_retries (2)");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn non_recoverable_auth_error_fails_fast_without_retrying() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-noretry").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let counter = dir.path().join("attempts.txt");
    let script = format!(
        "c=$(cat '{p}' 2>/dev/null || echo 0); c=$((c+1)); echo \"$c\" > '{p}'; \
         echo 'HTTP 401 Unauthorized: invalid_api_key' >&2; exit 1",
        p = counter.display()
    );
    let policy = TaskRetryPolicy {
        max_retries: 3,
        base_delay_ms: 50,
        max_delay_ms: 200,
        total_budget_ms: 5_000,
        min_remaining_ms: 500,
    };
    let orch = build_orchestrator(dir.path(), "authfail", &script, policy);

    let mut req =
        TaskRequest::new(HarnessKind::Custom("authfail".into()), "hello").with_policy(SessionPolicy::fresh_session());
    req.timeout_ms = Some(10_000);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "HARNESS_ERROR");

    let attempts: u32 = std::fs::read_to_string(&counter).unwrap().trim().parse().unwrap();
    assert_eq!(attempts, 1, "non-recoverable 401 must fail immediately without retrying");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn deadline_headroom_guard_prevents_late_retry_conflict() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-headroom").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let counter = dir.path().join("attempts.txt");
    let script = format!(
        "c=$(cat '{p}' 2>/dev/null || echo 0); c=$((c+1)); echo \"$c\" > '{p}'; \
         sleep 0.1; echo 'HTTP 503 Service Unavailable' >&2; exit 1",
        p = counter.display()
    );
    // Require 500ms remaining after backoff, while total timeout is only 400ms:
    // attempt 1 finishes around ~120ms leaving ~280ms < (50ms + 500ms), so retry MUST NOT launch.
    let policy = TaskRetryPolicy {
        max_retries: 3,
        base_delay_ms: 50,
        max_delay_ms: 200,
        total_budget_ms: 5_000,
        min_remaining_ms: 500,
    };
    let orch = build_orchestrator(dir.path(), "tight", &script, policy);

    let mut req =
        TaskRequest::new(HarnessKind::Custom("tight".into()), "hello").with_policy(SessionPolicy::fresh_session());
    req.timeout_ms = Some(400);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "HARNESS_ERROR");

    let attempts: u32 = std::fs::read_to_string(&counter).unwrap().trim().parse().unwrap();
    assert_eq!(attempts, 1, "must not launch a retry when remaining deadline headroom is insufficient");

    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn cancel_during_backoff_wakes_immediately() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-cancel").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = "echo 'HTTP 503 Service Unavailable' >&2; exit 1";
    let policy = TaskRetryPolicy {
        max_retries: 2,
        base_delay_ms: 10_000,
        max_delay_ms: 10_000,
        total_budget_ms: 30_000,
        min_remaining_ms: 500,
    };
    let orch = build_orchestrator(dir.path(), "slowbackoff", script, policy);

    let mut req = TaskRequest::new(HarnessKind::Custom("slowbackoff".into()), "hello")
        .with_policy(SessionPolicy::fresh_session());
    req.timeout_ms = Some(25_000);
    let handle = orch.submit(req).unwrap();
    let task_id = handle.task_id.clone();

    // Wait briefly for attempt 1 to fail and enter the 10s backoff sleep, then cancel.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let t0 = Instant::now();
    assert!(orch.cancel_task(&task_id));
    let err = handle.wait().await.unwrap_err();
    assert_eq!(err.code, "CANCELLED");
    assert!(t0.elapsed() < Duration::from_secs(2), "cancel took too long: {:?}", t0.elapsed());

    orch.shutdown(Duration::from_secs(2)).await;
}
