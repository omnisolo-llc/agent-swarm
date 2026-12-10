//! Regression tests for slot, session, pending-create counter, and child-process leaks.
//!
//! All tests use real local subprocesses (POSIX shell / Python scripts) and real
//! `LocalProcessProvider` sandboxes on disk.

use agent_swarm_core::{
    HarnessKind, IsolationMode, ProcessSpec, SandboxHandle, SandboxSpec, SandboxTier, SessionPolicy, SwarmError,
    TaskRequest,
};
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_harnesses::{AcpV1Config, AcpV1Driver, HarnessRegistry};
use agent_swarm_orchestrator::{OrchestratorConfig, SlotState, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_sandbox::{ExecOutput, LocalProcessConfig, LocalProcessProvider, SandboxProvider};
use async_trait::async_trait;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn pid_dead_or_reaped(pid: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat.contains(") X "),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: signal 0 checks process existence.
        unsafe { libc::kill(pid, 0) != 0 }
    }
}

async fn wait_pid_gone(pid: i32, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pid_dead_or_reaped(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pid_dead_or_reaped(pid)
}

/// 1. Hung child ignoring JSON-RPC `session/cancel` (and trapping SIGTERM):
///    `run_turn` enforces `cancel_grace_ms`, force-closes/kills the wedged session,
///    reaps the child process, releases the slot back to `Idle`, and a subsequent
///    task on `max_slots = 1` succeeds immediately.
#[tokio::test]
async fn run_turn_grace_kills_hung_child_ignoring_cancel_and_releases_slot() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-hung-turn").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let pid_file = dir.path().join("hung_acp.pid");

    // Real ACP v1 script: handles initialize + session/new; if prompt contains "hang",
    // records its PID, ignores SIGTERM, ignores `session/cancel`, and sleeps forever.
    let acp_script = write_executable(
        dir.path(),
        "stubborn-acp.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, signal, sys, time

signal.signal(signal.SIGTERM, signal.SIG_IGN)
PID_FILE = {pid_file:?}

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "acp-stubborn-1"}}}}), flush=True)
    elif method == "session/prompt":
        prompt_text = msg.get("params", {{}}).get("prompt", [{{}}])[0].get("text", "")
        if "hang" in prompt_text:
            tmp = PID_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))
            os.replace(tmp, PID_FILE)
            # Ignore all subsequent cancel notifications and hang indefinitely.
            time.sleep(300)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "acp-stubborn-1", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": f"ok:{{prompt_text}}"}}}}}}}}), flush=True)
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}}), flush=True)
    elif method == "session/cancel":
        # Deliberately ignore cancel!
        pass
"#,
            pid_file = pid_file.to_string_lossy().into_owned()
        ),
    );

    // Give AcpV1Config a LONG internal cancel_grace_ms (60s) so we specifically
    // prove that `OrchestratorConfig::cancel_grace_ms` bounds `run_turn` even when
    // the driver itself would otherwise keep waiting on cooperative cancel.
    let mut acp_cfg = AcpV1Config::new(acp_script.to_string_lossy().into_owned(), Vec::<String>::new());
    acp_cfg.cancel_grace_ms = 60_000;
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 60_000,
        cancel_grace_ms: 250,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
    orch.warm_up().await.unwrap();

    // (a) Timeout path: task times out at 1500ms, run_turn waits ~250ms grace, then force-kills
    //     (far faster than AcpV1Config::cancel_grace_ms = 60_000ms).
    let t0 = tokio::time::Instant::now();
    let mut req = TaskRequest::new(HarnessKind::AcpV1, "hang-timeout");
    req.timeout_ms = Some(1_500);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "TIMEOUT");
    assert!(t0.elapsed() < Duration::from_secs(20), "run_turn hung past cancel_grace_ms: {:?}", t0.elapsed());

    if let Ok(raw) = std::fs::read_to_string(&pid_file) {
        if let Ok(hung_pid) = raw.trim().parse::<i32>() {
            assert!(
                wait_pid_gone(hung_pid, Duration::from_secs(10)).await,
                "hung child pid {hung_pid} was not killed/reaped"
            );
        }
    }

    let status = orch.pool_status();
    assert_eq!(status.slots.len(), 1);
    assert_eq!(status.slots[0].state, SlotState::Idle, "slot must return to Idle after forced grace-kill");
    assert_eq!(status.live_sessions, 0, "wedged session must be discarded");

    // Subsequent normal task succeeds immediately on the same single slot!
    let ok = orch.run(TaskRequest::new(HarnessKind::AcpV1, "after-timeout")).await.unwrap();
    assert_eq!(ok.output, "ok:after-timeout");

    // (b) Explicit cancel path on hung child.
    let _ = std::fs::remove_file(&pid_file);
    let handle = orch.submit(TaskRequest::new(HarnessKind::AcpV1, "hang-cancel")).unwrap();
    for _ in 0..400 {
        if pid_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pid_file.exists(), "second hung child should have started");
    let hung_pid2: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    let t1 = tokio::time::Instant::now();
    assert!(orch.cancel_task(&handle.task_id));
    let cerr = handle.wait().await.unwrap_err();
    assert_eq!(cerr.code, "CANCELLED");
    assert!(t1.elapsed() < Duration::from_secs(20), "cancel hung past cancel_grace_ms: {:?}", t1.elapsed());
    assert!(
        wait_pid_gone(hung_pid2, Duration::from_secs(10)).await,
        "hung child pid {hung_pid2} was not killed/reaped"
    );

    let ok2 = orch.run(TaskRequest::new(HarnessKind::AcpV1, "after-cancel")).await.unwrap();
    assert_eq!(ok2.output, "ok:after-cancel");

    orch.shutdown(Duration::from_secs(2)).await;
}

/// 2. Hung `start_session` (ACP process hangs forever before answering `initialize`):
///    deadline and explicit cancellation both abort cleanly, kill the child, and
///    release the slot so the next task succeeds immediately.
#[tokio::test]
async fn hung_start_session_aborts_on_deadline_and_cancel_and_releases_slot() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-hung-start").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let pid_file = dir.path().join("hang_init.pid");
    let flag_file = dir.path().join("should_hang");
    std::fs::write(&flag_file, "1").unwrap();

    let acp_script = write_executable(
        dir.path(),
        "hang-init-acp.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, pathlib, signal, sys, time

signal.signal(signal.SIGTERM, signal.SIG_IGN)
PID_FILE = {pid_file:?}
FLAG_FILE = pathlib.Path({flag_file:?})

if FLAG_FILE.exists():
    tmp = PID_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    os.replace(tmp, PID_FILE)
    time.sleep(300)

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "acp-ok-1"}}}}), flush=True)
    elif method == "session/prompt":
        prompt_text = msg.get("params", {{}}).get("prompt", [{{}}])[0].get("text", "")
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "acp-ok-1", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": f"started:{{prompt_text}}"}}}}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}}), flush=True)
"#,
            pid_file = pid_file.to_string_lossy().into_owned(),
            flag_file = flag_file.to_string_lossy().into_owned(),
        ),
    );

    let mut acp_cfg = AcpV1Config::new(acp_script.to_string_lossy().into_owned(), Vec::<String>::new());
    acp_cfg.startup_timeout_ms = 60_000; // Long driver timeout -> orchestrator deadline/cancel must win!
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();
    orch.warm_up().await.unwrap();

    // (a) Deadline fires during hung `start_session` (far below startup_timeout_ms = 60_000ms).
    let t0 = tokio::time::Instant::now();
    let mut req = TaskRequest::new(HarnessKind::AcpV1, "hello");
    req.timeout_ms = Some(1_000);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "TIMEOUT");
    assert!(t0.elapsed() < Duration::from_secs(20), "hung start_session ignored task deadline");
    if let Ok(raw) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<i32>() {
            assert!(wait_pid_gone(pid, Duration::from_secs(10)).await, "hung startup child {pid} leaked");
        }
    }
    assert_eq!(orch.pool_status().slots[0].state, SlotState::Idle);
    assert_eq!(orch.pending_create_counts(), (0, 0));

    // (b) Explicit cancel fires during hung `start_session`.
    let _ = std::fs::remove_file(&pid_file);
    let handle = orch.submit(TaskRequest::new(HarnessKind::AcpV1, "hello2")).unwrap();
    for _ in 0..400 {
        if pid_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pid_file.exists(), "startup child should have spawned");
    let pid2: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert!(orch.cancel_task(&handle.task_id));
    let cerr = handle.wait().await.unwrap_err();
    assert_eq!(cerr.code, "CANCELLED");
    assert!(wait_pid_gone(pid2, Duration::from_secs(10)).await, "cancelled startup child {pid2} leaked");
    assert_eq!(orch.pool_status().slots[0].state, SlotState::Idle);

    // (c) Disable hang flag and confirm the single slot immediately serves new work.
    std::fs::remove_file(&flag_file).unwrap();
    let ok = orch.run(TaskRequest::new(HarnessKind::AcpV1, "recovered")).await.unwrap();
    assert_eq!(ok.output, "started:recovered");

    orch.shutdown(Duration::from_secs(2)).await;
}

/// 3. Mixed `shared` vs exclusive pooled slot starvation & idle shared-slot eviction:
///    - Idle empty shared slots filling `max_slots` are evicted when a new tenant's
///      `SharedSandbox` task OR an exclusive `FreshSession` task arrives.
///    - Idle exclusive slots filling `max_slots` are evicted when a `SharedSandbox`
///      task arrives.
#[tokio::test]
async fn mixed_shared_and_exclusive_slots_evict_idle_instead_of_no_capacity() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-mixed-slots").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mock = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock.clone(),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 2,
        }],
        slot_wait_timeout_ms: 3_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();

    // Fill max_slots = 2 with two SharedSandbox slots for tenant-a and tenant-b,
    // then close both sessions (leaving 2 idle EMPTY shared slots, 0 running agents).
    for tenant in ["tenant-a", "tenant-b"] {
        let res = orch
            .run(
                TaskRequest::new(mock.clone(), format!("hi-{tenant}"))
                    .with_tenant(tenant)
                    .with_isolation_mode(IsolationMode::SharedSandbox),
            )
            .await
            .unwrap();
        assert_eq!(res.output, format!("echo: hi-{tenant}"));
        assert!(orch.close_session(&res.session_id).await.unwrap());
    }
    assert_eq!(orch.pool_status().slots.len(), 2);
    assert_eq!(orch.pool_status().live_sessions, 0);

    // (a) A 3rd distinct tenant with SharedSandbox must evict an idle empty shared slot (NOT NO_CAPACITY!).
    let tc = orch
        .run(
            TaskRequest::new(mock.clone(), "hi-tenant-c")
                .with_tenant("tenant-c")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(tc.output, "echo: hi-tenant-c");
    assert!(orch.close_session(&tc.session_id).await.unwrap());

    // (b) An exclusive FreshSession must evict an idle empty shared slot (NOT NO_CAPACITY!).
    let ex1 = orch
        .run(TaskRequest::new(mock.clone(), "exclusive-1").with_policy(SessionPolicy::fresh_session()))
        .await
        .unwrap();
    assert_eq!(ex1.output, "echo: exclusive-1");

    // Fill BOTH slots with idle exclusive slots (reuse_warm = false forces a 2nd exclusive slot).
    let ex2 = orch
        .run(TaskRequest::new(mock.clone(), "exclusive-2").with_policy(SessionPolicy::FreshSession {
            reuse_warm_sandbox: false,
            workspace_mode: agent_swarm_core::WorkspaceIsolation::CleanScratch,
        }))
        .await
        .unwrap();
    assert_eq!(ex2.output, "echo: exclusive-2");
    assert_ne!(ex1.slot_id, ex2.slot_id);
    assert_eq!(orch.pool_status().slots.len(), 2);

    // (c) Now all max_slots = 2 are idle exclusive slots: a SharedSandbox task MUST evict
    //     one idle exclusive slot instead of hitting NO_CAPACITY!
    let sh_after = orch
        .run(
            TaskRequest::new(mock.clone(), "shared-after-exclusive")
                .with_tenant("tenant-d")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(sh_after.output, "echo: shared-after-exclusive");

    // (d) Even when the shared slot still holds an IDLE (unclosed) session, an exclusive
    //     FreshSession with `reuse_warm_sandbox = false` (or when all slots are occupied idle
    //     shared slots) still evicts cleanly without NO_CAPACITY.
    let sh_after2 = orch
        .run(
            TaskRequest::new(mock.clone(), "shared-e")
                .with_tenant("tenant-e")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(sh_after2.output, "echo: shared-e");
    // Now both slots are occupied idle shared slots (`tenant-d` and `tenant-e`).
    let ex3 = orch.run(TaskRequest::new(mock.clone(), "exclusive-evicts-occupied-shared")).await.unwrap();
    assert_eq!(ex3.output, "echo: exclusive-evicts-occupied-shared");

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}

/// 4. Saturated `active_sessions` on a shared slot with idle (`!busy`) sessions:
///    LRU-evicts the oldest idle session instead of failing with `NO_CAPACITY`.
#[tokio::test]
async fn saturated_shared_slot_lru_evicts_idle_session_instead_of_no_capacity() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-shared-lru").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mock = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock.clone(),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 1,
        }],
        max_sessions_per_shared_sandbox: 2,
        slot_wait_timeout_ms: 3_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();

    let s1 = orch
        .run(
            TaskRequest::new(mock.clone(), "remember first-session")
                .with_tenant("shared-t")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    let s2 = orch
        .run(
            TaskRequest::new(mock.clone(), "remember second-session")
                .with_tenant("shared-t")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(s1.slot_id, s2.slot_id, "both sessions share the single warm slot");
    assert_eq!(orch.pool_status().live_sessions, 2);

    // Slot is now at max_sessions_per_shared_sandbox = 2 with both s1 and s2 idle.
    // A 3rd session on the same tenant MUST LRU-evict s1 and succeed on the same slot!
    let s3 = orch
        .run(
            TaskRequest::new(mock.clone(), "remember third-session")
                .with_tenant("shared-t")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(s3.slot_id, s1.slot_id);
    assert_eq!(orch.pool_status().live_sessions, 2);

    // s1 was LRU-evicted (no longer live, but its capsule was exported before eviction!).
    let s1_err = orch
        .run(TaskRequest::new(mock.clone(), "recall").with_policy(SessionPolicy::reuse(s1.session_id.clone())))
        .await
        .unwrap_err();
    assert_eq!(s1_err.code, "SESSION_NOT_FOUND");
    let cap = orch.export_capsule(&s1.session_id).await.unwrap();
    assert!(cap.turns.iter().any(|t| t.content.contains("first-session")));

    // s2 is still alive and reusable!
    let s2_recall = orch
        .run(TaskRequest::new(mock.clone(), "recall").with_policy(SessionPolicy::reuse(s2.session_id.clone())))
        .await
        .unwrap();
    assert_eq!(s2_recall.output, "memory=second-session");

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}

/// 5. Cancelled (and timed-out) `obtain_shared_slot` during sandbox creation:
///    RAII `PendingCreateGuard` restores both `pending_creates` and
///    `pending_shared_creates` back to `0` and wakes waiters immediately.
#[tokio::test]
async fn cancelled_shared_slot_creation_releases_pending_counters() {
    #[derive(Debug)]
    struct BlockingCreateProvider {
        inner: LocalProcessProvider,
        block_next: AtomicBool,
        entered: Arc<Notify>,
    }

    #[async_trait]
    impl SandboxProvider for BlockingCreateProvider {
        fn name(&self) -> &'static str {
            "blocking-shared-local"
        }
        fn tier(&self) -> SandboxTier {
            self.inner.tier()
        }
        async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle, SwarmError> {
            if self.block_next.swap(false, Ordering::SeqCst) {
                self.entered.notify_waiters();
                std::future::pending::<()>().await;
            }
            self.inner.create(spec).await
        }
        fn wrap_process(&self, handle: &SandboxHandle, spec: ProcessSpec) -> Result<ProcessSpec, SwarmError> {
            self.inner.wrap_process(handle, spec)
        }
        async fn exec(
            &self,
            handle: &SandboxHandle,
            spec: ProcessSpec,
            timeout: Duration,
        ) -> Result<ExecOutput, SwarmError> {
            self.inner.exec(handle, spec, timeout).await
        }
        async fn reset_slot(&self, handle: &SandboxHandle) -> Result<(), SwarmError> {
            self.inner.reset_slot(handle).await
        }
        async fn prepare_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<SandboxHandle, SwarmError> {
            self.inner.prepare_session(handle, session_id).await
        }
        async fn cleanup_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<(), SwarmError> {
            self.inner.cleanup_session(handle, session_id).await
        }
        async fn pause(&self, handle: &SandboxHandle) -> Result<(), SwarmError> {
            self.inner.pause(handle).await
        }
        async fn resume(&self, handle: &SandboxHandle) -> Result<(), SwarmError> {
            self.inner.resume(handle).await
        }
        async fn destroy(&self, handle: &SandboxHandle) -> Result<(), SwarmError> {
            self.inner.destroy(handle).await
        }
        async fn reap_orphans(&self) -> Result<usize, SwarmError> {
            self.inner.reap_orphans().await
        }
    }

    let dir = tempfile::Builder::new()
        .prefix("agent-swarm-cancel-shared-create")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mock = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

    let entered = Arc::new(Notify::new());
    let provider = Arc::new(BlockingCreateProvider {
        inner: LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap(),
        block_next: AtomicBool::new(true),
        entered: Arc::clone(&entered),
    });
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock.clone(),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 1,
        }],
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
        .config(cfg)
        .build()
        .unwrap();

    // (a) Cancel while blocked inside `obtain_shared_slot` -> `create_slot_inner`.
    let first = orch
        .submit(
            TaskRequest::new(mock.clone(), "first-shared")
                .with_tenant("t-cancel")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .unwrap();
    entered.notified().await;
    assert_eq!(orch.pending_create_counts(), (1, 1));
    assert!(orch.cancel_task(&first.task_id));
    let err = first.wait().await.unwrap_err();
    assert_eq!(err.code, "CANCELLED");
    assert_eq!(
        orch.pending_create_counts(),
        (0, 0),
        "both pending_creates and pending_shared_creates must return to 0"
    );

    // (b) Timeout while blocked inside `obtain_shared_slot` -> `create_slot_inner`.
    provider.block_next.store(true, Ordering::SeqCst);
    let mut timed_req = TaskRequest::new(mock.clone(), "timed-shared")
        .with_tenant("t-cancel")
        .with_isolation_mode(IsolationMode::SharedSandbox);
    timed_req.timeout_ms = Some(250);
    let terr = orch.run(timed_req).await.unwrap_err();
    assert_eq!(terr.code, "TIMEOUT");
    assert_eq!(orch.pending_create_counts(), (0, 0));

    // (c) Subsequent SharedSandbox task on max_slots = 1 succeeds immediately!
    let ok = orch
        .run(
            TaskRequest::new(mock.clone(), "after-cancelled-shared")
                .with_tenant("t-cancel")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(ok.output, "echo: after-cancelled-shared");
    assert_eq!(orch.pending_create_counts(), (0, 0));

    orch.shutdown(Duration::from_secs(2)).await;
}

/// 6. Dead/crashed session supervisor:
///    - A persistent agent that exits right after answering a turn is discarded
///      immediately upon turn completion (zero stale session / `active_sessions` entry).
///    - A persistent agent killed externally (`SIGKILL`) while idle inside a
///      saturated `SharedSandbox` slot is evicted cleanly both on next slot request
///      and during `run_maintenance`.
#[tokio::test]
async fn dead_session_supervisor_cleans_up_slot_and_active_sessions() {
    let dir = tempfile::Builder::new().prefix("agent-swarm-dead-sup").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    // (a) Line-delimited persistent agent that prints one answer + done marker and exits immediately.
    let self_exit_script = write_executable(
        dir.path(),
        "self-exit-agent.sh",
        r#"#!/bin/sh
IFS= read -r line
printf 'one-turn:%s pid=%s\n' "$line" "$$"
echo "@@AGENT_SWARM_DONE@@"
exit 0
"#,
    );
    let mock_script = CustomCliDriver::write_mock_script(dir.path()).unwrap();

    let exit_kind = HarnessKind::Custom("self-exit".into());
    let mock_kind = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::line_delimited(
        "self-exit",
        "/bin/sh",
        vec![self_exit_script.to_string_lossy().into_owned()],
    ))));
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &mock_script)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![
            WarmPoolSpec { harness: exit_kind.clone(), tier: SandboxTier::LocalProcess, min_warm: 0, max_slots: 1 },
            WarmPoolSpec { harness: mock_kind.clone(), tier: SandboxTier::LocalProcess, min_warm: 0, max_slots: 1 },
        ],
        max_sessions_per_shared_sandbox: 1,
        slot_wait_timeout_ms: 3_000,
        default_task_timeout_ms: 60_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();

    // Run on SharedSandbox with an agent that exits immediately after completing the turn.
    let r_exit = orch
        .run(
            TaskRequest::new(exit_kind.clone(), "bye")
                .with_tenant("t-exit")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert!(r_exit.output.starts_with("one-turn:bye pid="), "unexpected output: {}", r_exit.output);
    let self_exit_pid: i32 =
        r_exit.output.split_whitespace().find_map(|p| p.strip_prefix("pid=")).unwrap().parse().unwrap();
    // Wait until the OS finishes exiting the shell process after stdout flush.
    for _ in 0..200 {
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string(format!("/proc/{self_exit_pid}/stat")) {
                Err(_) => break,
                Ok(stat) if stat.contains(") Z ") || stat.contains(") X ") => break,
                Ok(_) => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let _ = orch.run_maintenance().await.unwrap();
    assert_eq!(orch.pool_status().live_sessions, 0, "dead self-exited session must not linger");

    // (b) Persistent agent on a saturated SharedSandbox (max_slots=1, max_per_slot=1) killed via SIGKILL.
    let r1 = orch
        .run(
            TaskRequest::new(mock_kind.clone(), "whoami")
                .with_tenant("t-kill")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    let pid: i32 = r1.output.split_whitespace().find_map(|p| p.strip_prefix("pid=")).unwrap().parse().unwrap();
    let home_r1 = orch
        .run(
            TaskRequest::new(mock_kind.clone(), "printenv HOME")
                .with_policy(SessionPolicy::reuse(r1.session_id.clone())),
        )
        .await
        .unwrap()
        .output
        .trim_start_matches("HOME=")
        .to_owned();
    assert!(Path::new(&home_r1).exists());

    // Kill the idle agent process externally.
    // SAFETY: signalling our own test child process.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    for _ in 0..100 {
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Err(_) => break,
                Ok(stat) if stat.contains(") Z ") || stat.contains(") X ") => break,
                Ok(_) => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Without even calling maintenance, submitting a new SharedSandbox task on the saturated
    // slot immediately evicts the dead supervisor, cleans up its session dir, and succeeds!
    let r2 = orch
        .run(
            TaskRequest::new(mock_kind.clone(), "whoami")
                .with_tenant("t-kill")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(r2.slot_id, r1.slot_id);
    assert!(!Path::new(&home_r1).exists(), "dead session's isolated HOME directory must be cleaned up");
    assert_eq!(orch.pool_status().live_sessions, 1);

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}

/// 7. Event-flooding hung ACP child ignoring `session/cancel` & `SIGTERM`:
///    Proves `run_turn`'s `select!` priority prevents stdout/event floods from
///    starving `deadline` / `grace_deadline`, and proves `AcpSession::shutdown`
///    immediately kills & reaps on `cancel.is_cancelled()` even when
///    `AcpV1Config::cancel_grace_ms` is huge (60s).
#[tokio::test]
async fn run_turn_flooding_child_cannot_starve_timeout_or_grace_kill() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-flood-turn").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let pid_file = dir.path().join("flood_acp.pid");

    let acp_script = write_executable(
        dir.path(),
        "flood-acp.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, signal, sys, time

signal.signal(signal.SIGTERM, signal.SIG_IGN)
PID_FILE = {pid_file:?}

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "acp-flood-1"}}}}), flush=True)
    elif method == "session/prompt":
        prompt_text = msg.get("params", {{}}).get("prompt", [{{}}])[0].get("text", "")
        if "flood" in prompt_text:
            tmp = PID_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))
            os.replace(tmp, PID_FILE)
            chunk = json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "acp-flood-1", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "spam "}}}}}}}})
            while True:
                print(chunk, flush=True)
                time.sleep(0.002)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "acp-flood-1", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": f"clean:{{prompt_text}}"}}}}}}}}), flush=True)
            print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}}), flush=True)
"#,
            pid_file = pid_file.to_string_lossy().into_owned()
        ),
    );

    let mut acp_cfg = AcpV1Config::new(acp_script.to_string_lossy().into_owned(), Vec::<String>::new());
    acp_cfg.cancel_grace_ms = 60_000;
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        slot_wait_timeout_ms: 5_000,
        default_task_timeout_ms: 60_000,
        cancel_grace_ms: 250,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();
    orch.warm_up().await.unwrap();

    let t0 = tokio::time::Instant::now();
    let mut req = TaskRequest::new(HarnessKind::AcpV1, "flood-forever");
    req.timeout_ms = Some(1_000);
    let err = orch.run(req).await.unwrap_err();
    assert_eq!(err.code, "TIMEOUT");
    assert!(
        t0.elapsed() < Duration::from_secs(20),
        "event-flooding child starved timeout/grace-kill: {:?}",
        t0.elapsed()
    );
    if let Ok(raw) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<i32>() {
            assert!(wait_pid_gone(pid, Duration::from_secs(10)).await, "flooding child pid {pid} leaked");
        }
    }
    assert_eq!(orch.pool_status().slots[0].state, SlotState::Idle);
    assert_eq!(orch.pool_status().live_sessions, 0);

    let ok = orch.run(TaskRequest::new(HarnessKind::AcpV1, "after-burst")).await.unwrap();
    assert_eq!(ok.output, "clean:after-burst");

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}

/// 8. Concurrent race stress: shared-slot eviction, `ReuseSession`, `close_session`,
///    random `cancel_task`, and concurrent `run_maintenance` sweeps with
///    `max_slots = 1`, `max_sessions_per_shared_sandbox = 2`.
///    Verifies zero TOCTOU kills of active reuse turns, zero leaked pending counters,
///    zero stuck busy slots, and zero `NO_CAPACITY` starvation afterward.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_shared_eviction_reuse_close_and_maintenance_stress() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-race-stress").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mock = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock.clone(),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 1,
        }],
        max_sessions_per_shared_sandbox: 2,
        session_idle_ttl_ms: 200,
        slot_wait_timeout_ms: 20_000,
        default_task_timeout_ms: 60_000,
        cancel_grace_ms: 250,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();

    // Seed an active shared session that will be reused while maintenance + close_session race.
    let seeded = orch
        .run(
            TaskRequest::new(mock.clone(), "remember race-seed")
                .with_tenant("t-stress")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();

    // Launch a slow ReuseSession turn alongside concurrent close_session + maintenance sweeps
    // (after the 200ms idle TTL has elapsed so maintenance sees it as TTL-expired if idle).
    tokio::time::sleep(Duration::from_millis(240)).await;
    let reuse_handle = orch
        .submit(
            TaskRequest::new(mock.clone(), "sleep 0.5").with_policy(SessionPolicy::reuse(seeded.session_id.clone())),
        )
        .unwrap();

    // Wait briefly until the reuse turn is running, then hammer with close_session + run_maintenance.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (close_res, maint_res) = tokio::join!(orch.close_session(&seeded.session_id), orch.run_maintenance());
    match close_res {
        Err(SwarmError::SessionBusy(_)) | Ok(false) | Ok(true) => {}
        Err(other) => panic!("unexpected close_session error during active reuse: {other}"),
    }
    let _ = maint_res.unwrap();
    let reuse_out = reuse_handle.wait().await.unwrap();
    assert_eq!(reuse_out.output, "slept");

    // Concurrent storm: 4 shared tasks (2 cancelled + 2 normal) + concurrent maintenance.
    let stop_maint = Arc::new(AtomicBool::new(false));
    let orch_m = Arc::clone(&orch);
    let stop_m = Arc::clone(&stop_maint);
    let maint_task = tokio::spawn(async move {
        while !stop_m.load(Ordering::Relaxed) {
            let _ = orch_m.run_maintenance().await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });

    let mut handles = Vec::new();
    for i in 0..4 {
        let prompt = if i % 2 == 0 { "sleep 10".to_owned() } else { format!("storm-{i}") };
        let h = orch
            .submit(
                TaskRequest::new(mock.clone(), prompt)
                    .with_tenant("t-stress")
                    .with_isolation_mode(IsolationMode::SharedSandbox),
            )
            .unwrap();
        handles.push((i, h));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    for (i, h) in &handles {
        if i % 2 == 0 {
            let _ = orch.cancel_task(&h.task_id);
        }
    }
    for (i, h) in handles {
        let res = h.wait().await;
        if i % 2 != 0 {
            let ok = res.expect("non-cancelled stress task must not hit NO_CAPACITY or leak");
            assert_eq!(ok.output, format!("echo: storm-{i}"));
        }
    }
    stop_maint.store(true, Ordering::Relaxed);
    let _ = maint_task.await;

    assert_eq!(orch.pending_create_counts(), (0, 0));
    let status = orch.pool_status();
    assert!(
        status.slots.iter().all(|s| s.state == SlotState::Idle),
        "no slot may remain Busy/Draining after stress storm: {:?}",
        status.slots
    );

    // Final task on a DIFFERENT tenant proves zero starvation.
    let final_ok = orch
        .run(
            TaskRequest::new(mock.clone(), "post-stress-ok")
                .with_tenant("t-other")
                .with_isolation_mode(IsolationMode::SharedSandbox),
        )
        .await
        .unwrap();
    assert_eq!(final_ok.output, "echo: post-stress-ok");

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}

/// 9. Budget rejection before `run_turn` on `ReuseSession`:
///    `SlotTurnGuard` must release the slot back to `Idle` WITHOUT killing or
///    cancelling the live reusable session.
#[tokio::test]
async fn budget_exceeded_before_reuse_turn_preserves_live_session_and_releases_slot() {
    use agent_swarm_core::PayerMode;
    use agent_swarm_quota::{BudgetScope, UsageLedger};

    let dir =
        tempfile::Builder::new().prefix("agent-swarm-reuse-budget").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mock = HarnessKind::Custom("mock".into());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let ledger = Arc::new(UsageLedger::new());
    let scope = BudgetScope { tenant: "t-budget".into(), payer: PayerMode::ManagedApi };
    ledger.set_budget(scope.clone(), 100);

    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock.clone(),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 1,
        }],
        default_reservation_micro_usd: 50,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(provider.clone())
        .ledger(Arc::clone(&ledger))
        .config(cfg)
        .build()
        .unwrap();

    // First turn succeeds and stores process memory.
    let first = orch.run(TaskRequest::new(mock.clone(), "remember cobalt").with_tenant("t-budget")).await.unwrap();
    assert_eq!(first.output, "stored");

    // Request a reuse turn whose reservation exceeds the remaining budget -> must fail BEFORE run_turn.
    let mut over = TaskRequest::new(mock.clone(), "recall")
        .with_tenant("t-budget")
        .with_policy(SessionPolicy::reuse(first.session_id.clone()));
    over.budget_micro_usd = Some(500);
    let err = orch.run(over).await.unwrap_err();
    assert_eq!(err.code, "BUDGET_EXCEEDED");

    // Slot must be back to Idle AND the live session must still be alive & intact!
    let status = orch.pool_status();
    assert_eq!(status.slots.len(), 1);
    assert_eq!(status.slots[0].state, SlotState::Idle);
    assert_eq!(status.live_sessions, 1);

    let recall = orch
        .run(
            TaskRequest::new(mock.clone(), "recall")
                .with_tenant("t-budget")
                .with_policy(SessionPolicy::reuse(first.session_id.clone())),
        )
        .await
        .unwrap();
    assert_eq!(recall.output, "memory=cobalt");

    orch.shutdown(Duration::from_secs(2)).await;
    assert_eq!(provider.live_count(), 0);
}
