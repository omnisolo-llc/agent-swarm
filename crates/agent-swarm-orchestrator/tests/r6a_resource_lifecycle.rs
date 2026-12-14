//! Zero-mock integration regression tests for PR A resource limits,
//! lifecycle bounds, task-trimming HoL fairness, and session-spawn serialization.

use agent_swarm_core::{HarnessKind, IsolationMode, OnMissing, SandboxTier, SessionPolicy, TaskRequest};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver, DEFAULT_DONE_MARKER};
use agent_swarm_orchestrator::{OrchestratorConfig, SlotState, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const WORKER: &str = "worker";

fn worker_kind() -> HarnessKind {
    HarnessKind::Custom(WORKER.into())
}

fn write_worker_script(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("worker.sh");
    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    "hold "*)
      gate="${{line#hold }}"
      while [ ! -f "$gate" ]; do
        sleep 0.02
      done
      echo "released"
      ;;
    "sleep "*)
      secs="${{line#sleep }}"
      sleep "$secs"
      echo "slept"
      ;;
    "echo "*)
      printf '%s\n' "${{line#echo }}"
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

fn setup(cfg_override: impl FnOnce(&mut OrchestratorConfig)) -> (tempfile::TempDir, Arc<SwarmOrchestrator>) {
    let dir = tempfile::Builder::new().prefix("r6a-orch").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = write_worker_script(dir.path());
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::line_delimited(
        WORKER,
        "/bin/sh",
        vec![script.to_string_lossy().into_owned()],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).unwrap());
    let mut cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: worker_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 4,
        }],
        slot_wait_timeout_ms: 15_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    cfg_override(&mut cfg);
    let orch = SwarmOrchestrator::builder().registry(registry).provider(provider).config(cfg).build().unwrap();
    (dir, orch)
}

#[tokio::test]
async fn trim_tasks_evicts_completed_tasks_without_dropping_unfinished_head_task() {
    let (dir, orch) = setup(|cfg| {
        cfg.finished_task_retention = 2;
    });
    let gate = dir.path().join("hol.gate");

    let head = orch
        .submit(TaskRequest::new(worker_kind(), format!("hold {}", gate.display())).with_policy(
            SessionPolicy::FreshSandbox { min_tier: SandboxTier::LocalProcess, teardown_on_complete: true },
        ))
        .unwrap();

    // Complete 4 tasks while the head task is still active (`finished_task_retention = 2`).
    let mut fast_ids = Vec::new();
    for i in 0..4 {
        let h = orch
            .submit(TaskRequest::new(worker_kind(), format!("echo fast-{i}")).with_policy(
                SessionPolicy::FreshSandbox { min_tier: SandboxTier::LocalProcess, teardown_on_complete: true },
            ))
            .unwrap();
        let id = h.task_id.clone();
        h.wait().await.unwrap();
        fast_ids.push(id);
    }

    assert!(orch.task(&head.task_id).is_some_and(|s| !s.state.is_terminal()), "head task should still be active");
    assert!(orch.task_handle(&head.task_id).is_some(), "active head task must never be evicted");
    assert!(orch.task(&fast_ids[0]).is_none(), "oldest completed task should be trimmed");
    assert!(orch.task(&fast_ids[1]).is_none(), "second oldest completed task should be trimmed");
    assert!(orch.task(&fast_ids[2]).is_some(), "recent completed task within retention must stay");
    assert!(orch.task(&fast_ids[3]).is_some(), "latest completed task within retention must stay");

    std::fs::write(&gate, "go").unwrap();
    let res = head.wait().await.unwrap();
    assert_eq!(res.output, "released");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn task_timeout_is_clamped_by_max_task_timeout_ms() {
    let (_dir, orch) = setup(|cfg| {
        cfg.max_task_timeout_ms = 200;
        cfg.default_task_timeout_ms = 200;
    });

    let mut req = TaskRequest::new(worker_kind(), "sleep 5")
        .with_policy(SessionPolicy::FreshSandbox { min_tier: SandboxTier::LocalProcess, teardown_on_complete: true });
    req.timeout_ms = Some(60_000);
    let err = tokio::time::timeout(Duration::from_secs(3), orch.run(req))
        .await
        .expect("clamped timeout must abort long before caller's 60s request")
        .unwrap_err();

    assert_eq!(err.code, "TIMEOUT");
    assert!(err.message.contains("200"), "expected clamped 200ms timeout, got: {}", err.message);
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn dedicated_sandboxes_are_bounded_and_lru_evicted_when_idle() {
    let (dir, orch) = setup(|cfg| {
        cfg.warm_pools =
            vec![WarmPoolSpec { harness: worker_kind(), tier: SandboxTier::LocalProcess, min_warm: 0, max_slots: 4 }];
        cfg.max_dedicated_sandboxes = 1;
        cfg.slot_wait_timeout_ms = 200;
    });

    let gate = dir.path().join("dedicated.gate");
    let first = orch
        .submit(TaskRequest::new(worker_kind(), format!("hold {}", gate.display())).with_policy(
            SessionPolicy::FreshSandbox { min_tier: SandboxTier::LocalProcess, teardown_on_complete: false },
        ))
        .unwrap();

    // Wait until the first dedicated sandbox slot is live in the pool.
    let mut saw_dedicated = false;
    for _ in 0..100 {
        let dedicated_count = orch.pool_status().slots.iter().filter(|s| s.dedicated).count();
        if dedicated_count == 1 {
            saw_dedicated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_dedicated, "first task should register 1 dedicated slot");

    // A concurrent second dedicated request must fail with NO_CAPACITY while cap=1 is busy.
    let second_err = orch
        .run(TaskRequest::new(worker_kind(), "echo blocked").with_policy(SessionPolicy::FreshSandbox {
            min_tier: SandboxTier::LocalProcess,
            teardown_on_complete: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(second_err.code, "NO_CAPACITY");

    // Finish the first dedicated task so its dedicated slot is idle.
    std::fs::write(&gate, "go").unwrap();
    let first_res = first.wait().await.unwrap();

    // A sequential dedicated request evicts the idle dedicated slot and stays within cap=1.
    let third_res = orch
        .run(TaskRequest::new(worker_kind(), "echo third").with_policy(SessionPolicy::FreshSandbox {
            min_tier: SandboxTier::LocalProcess,
            teardown_on_complete: false,
        }))
        .await
        .unwrap();
    assert_eq!(third_res.output, "third");
    assert_ne!(third_res.slot_id, first_res.slot_id);
    let final_dedicated = orch.pool_status().slots.iter().filter(|s| s.dedicated).count();
    assert_eq!(final_dedicated, 1, "dedicated slots must stay bounded to max_dedicated_sandboxes=1");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn maintenance_scales_idle_exclusive_pooled_slots_down_to_min_warm() {
    let (dir, orch) = setup(|cfg| {
        cfg.warm_pools =
            vec![WarmPoolSpec { harness: worker_kind(), tier: SandboxTier::LocalProcess, min_warm: 1, max_slots: 3 }];
        cfg.session_idle_ttl_ms = 40;
    });
    orch.warm_up().await.unwrap();
    assert_eq!(orch.pool_status().slots.len(), 1);

    let gate = dir.path().join("scale.gate");
    let h1 = orch
        .submit(
            TaskRequest::new(worker_kind(), format!("hold {}", gate.display()))
                .with_policy(SessionPolicy::fresh_session()),
        )
        .unwrap();
    // Wait until slot 1 is busy so task 2 scales up a 2nd pooled slot.
    for _ in 0..100 {
        if orch.pool_status().slots.iter().any(|s| s.state == SlotState::Busy) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let h2 = orch
        .submit(
            TaskRequest::new(worker_kind(), format!("hold {}", gate.display()))
                .with_policy(SessionPolicy::fresh_session()),
        )
        .unwrap();
    for _ in 0..100 {
        if orch.pool_status().slots.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(orch.pool_status().slots.len() >= 2, "concurrent load should scale pool above min_warm");

    std::fs::write(&gate, "go").unwrap();
    h1.wait().await.unwrap();
    h2.wait().await.unwrap();

    // Pass 1 evicts idle sessions (detaching slot.session), Pass 2 after TTL scales excess unowned slots to min_warm.
    tokio::time::sleep(Duration::from_millis(80)).await;
    orch.run_maintenance().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    orch.run_maintenance().await.unwrap();
    assert_eq!(
        orch.pool_status().slots.len(),
        1,
        "idle unowned exclusive slots past session_idle_ttl_ms must scale back down to min_warm=1"
    );
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn concurrent_reuse_session_initial_spawn_rejects_race_with_session_busy() {
    let (dir, orch) = setup(|cfg| {
        cfg.slot_wait_timeout_ms = 5_000;
    });
    let gate = dir.path().join("race.gate");
    let session_id = agent_swarm_core::SessionId::new("r6a-race-session");

    let req1 =
        TaskRequest::new(worker_kind(), format!("hold {}", gate.display())).with_policy(SessionPolicy::ReuseSession {
            session_id: session_id.clone(),
            expected_fence: None,
            on_missing: OnMissing::StartFresh,
        });
    let req2 =
        TaskRequest::new(worker_kind(), format!("hold {}", gate.display())).with_policy(SessionPolicy::ReuseSession {
            session_id: session_id.clone(),
            expected_fence: None,
            on_missing: OnMissing::StartFresh,
        });

    let h1 = orch.submit(req1).unwrap();
    let h2 = orch.submit(req2).unwrap();

    // Wait until one of the two concurrent initial-spawn contenders fails with SESSION_BUSY
    // while the winner is still holding the gate open.
    for _ in 0..200 {
        let one_done = orch.task(&h1.task_id).is_some_and(|s| s.state.is_terminal())
            || orch.task(&h2.task_id).is_some_and(|s| s.state.is_terminal());
        if one_done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::fs::write(&gate, "go").unwrap();

    let (r1, r2) = tokio::join!(h1.wait(), h2.wait());
    match (r1, r2) {
        (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => {
            assert_eq!(ok.session_id, session_id);
            assert_eq!(err.code, "SESSION_BUSY");
        }
        other => panic!("expected exactly 1 success and 1 SESSION_BUSY race rejection, got: {other:?}"),
    }
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn stale_shared_slot_eviction_preserves_min_warm_exclusive_slot() {
    let (_dir, orch) = setup(|cfg| {
        cfg.warm_pools =
            vec![WarmPoolSpec { harness: worker_kind(), tier: SandboxTier::LocalProcess, min_warm: 1, max_slots: 4 }];
        cfg.session_idle_ttl_ms = 40;
    });
    orch.warm_up().await.unwrap();
    let initial = orch.pool_status().slots;
    assert_eq!(initial.len(), 1);
    let excl_id = initial[0].slot_id.clone();

    let mut req = TaskRequest::new(worker_kind(), "echo shared");
    req.isolation_mode = Some(IsolationMode::SharedSandbox);
    let res = orch.run(req).await.unwrap();
    assert_eq!(res.output, "shared");
    assert_ne!(res.slot_id, excl_id);
    assert_eq!(orch.pool_status().slots.len(), 2);

    // Close the shared session now so BOTH the empty shared slot and the warm
    // exclusive slot age past `session_idle_ttl_ms` together.
    assert!(orch.close_session(&res.session_id).await.unwrap());
    tokio::time::sleep(Duration::from_millis(80)).await;
    orch.run_maintenance().await.unwrap();

    let after = orch.pool_status().slots;
    assert_eq!(after.len(), 1, "min_warm=1 exclusive slot must be preserved");
    assert_eq!(after[0].slot_id, excl_id, "exclusive min_warm slot must not be evicted below min_warm");
    orch.shutdown(Duration::from_secs(2)).await;
}
