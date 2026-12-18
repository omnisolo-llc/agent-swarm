//! End-to-end policy tests: real agent processes (deterministic mock agent),
//! real local sandboxes on disk, real credential pool and budget ledger.

use agent_swarm_core::{
    HarnessKind, OnMissing, PayerMode, SandboxTier, SessionPolicy, SwarmEventKind, TaskRequest, WorkspaceIsolation,
};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_orchestrator::{OrchestratorConfig, OrchestratorSentinelConfig, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_quota::{AuthPool, AuthSlot, BudgetScope, PoolStrategy, UsageLedger};
use agent_swarm_sandbox::redact::REDACTED;
use agent_swarm_sandbox::{LeakRedactor, LocalProcessConfig, LocalProcessProvider};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MOCK: &str = "mock";

struct Env {
    _dir: tempfile::TempDir,
    base: PathBuf,
    orch: Arc<SwarmOrchestrator>,
    provider: Arc<LocalProcessProvider>,
}

fn mock_kind() -> HarnessKind {
    HarnessKind::Custom(MOCK.into())
}

fn setup(
    max_slots: usize,
    extra: impl FnOnce(&Path, &mut HarnessRegistry),
    pool: Option<AuthPool>,
    ledger: Option<UsageLedger>,
) -> Env {
    let dir = tempfile::Builder::new().prefix("agent-swarm-it").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().join("sandboxes");
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::mock_agent(MOCK, &script)));
    extra(dir.path(), &mut registry);
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(&base)).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots,
        }],
        slot_wait_timeout_ms: 15_000,
        default_task_timeout_ms: 30_000,
        ..OrchestratorConfig::default()
    };
    let mut b = SwarmOrchestrator::builder().registry(registry).provider(provider.clone()).config(cfg);
    if let Some(p) = pool {
        b = b.auth_pool(Arc::new(p));
    }
    if let Some(l) = ledger {
        b = b.ledger(Arc::new(l));
    }
    Env { _dir: dir, base, orch: b.build().unwrap(), provider }
}

fn task(prompt: &str, policy: SessionPolicy) -> TaskRequest {
    TaskRequest::new(mock_kind(), prompt).with_policy(policy)
}

fn pid_of(output: &str) -> i32 {
    output.split_whitespace().find_map(|p| p.strip_prefix("pid=")).unwrap().parse().unwrap()
}

#[tokio::test]
async fn reuse_session_preserves_context_and_recovers_via_capsule() {
    let env = setup(2, |_, _| {}, None, None);
    env.orch.warm_up().await.unwrap();

    let first = env.orch.run(task("remember kiwi", SessionPolicy::fresh_session())).await.unwrap();
    assert_eq!(first.output, "stored");
    let sid = first.session_id.clone();

    // Consecutive ReuseSession tasks hit the exact same live process and context.
    let who1 = env.orch.run(task("whoami", SessionPolicy::reuse(sid.clone()))).await.unwrap();
    let recall = env.orch.run(task("recall", SessionPolicy::reuse(sid.clone()))).await.unwrap();
    let who2 = env.orch.run(task("whoami", SessionPolicy::reuse(sid.clone()))).await.unwrap();
    assert_eq!(recall.output, "memory=kiwi");
    assert_eq!(pid_of(&who1.output), pid_of(&who2.output));
    assert_eq!(who1.slot_id, first.slot_id);
    assert_eq!(recall.session_id, sid);
    assert_eq!(recall.fence, first.fence, "fence is stable while the owner is unchanged");

    // A stale fence is rejected.
    let stale = env
        .orch
        .run(task(
            "recall",
            SessionPolicy::ReuseSession {
                session_id: sid.clone(),
                expected_fence: Some(agent_swarm_core::FenceToken(first.fence.0 + 100)),
                on_missing: OnMissing::Fail,
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(stale.code, "STALE_FENCE");

    // Kill the agent process: the slot dies. Wait until the OS terminates it so the
    // check below never races under heavy host load.
    let pid = pid_of(&who2.output);
    // SAFETY: signalling a child process we spawned.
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
        #[cfg(not(target_os = "linux"))]
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let fail = env.orch.run(task("recall", SessionPolicy::reuse(sid.clone()))).await.unwrap_err();
    assert_eq!(fail.code, "SESSION_NOT_FOUND");

    // ImportCapsuleToFresh recovers seamlessly into a new process with the prior context.
    let recover = env
        .orch
        .submit(task(
            "recall",
            SessionPolicy::ReuseSession {
                session_id: sid.clone(),
                expected_fence: None,
                on_missing: OnMissing::ImportCapsuleToFresh,
            },
        ))
        .unwrap();
    let recovered = recover.wait().await.unwrap();
    assert_eq!(recovered.session_id, sid, "recovered session keeps the caller's session id");
    assert!(recovered.output.contains("remember kiwi"), "capsule envelope carried prior turns: {}", recovered.output);
    assert!(recovered.output.ends_with("recall"));
    assert!(recovered.fence > first.fence, "ownership change advances the fence");
    let report = recovered.loss_report.clone().expect("loss report");
    assert_eq!(report.turns_carried, 8);
    let (events, _) = recover.subscribe(0);
    assert!(events.iter().any(|e| matches!(e.kind, SwarmEventKind::CapsuleImported { .. })));
    let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "events are gapless and monotonic");

    // The recovered session is live again and reusable.
    let who3 = env.orch.run(task("whoami", SessionPolicy::reuse(sid.clone()))).await.unwrap();
    assert_ne!(pid_of(&who3.output), pid);
    env.orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn fresh_session_reuses_warm_slot_with_zero_context_bleed() {
    let env = setup(1, |_, _| {}, None, None);
    env.orch.warm_up().await.unwrap();
    let a = env.orch.run(task("write secret-from-a", SessionPolicy::fresh_session())).await.unwrap();
    assert_eq!(a.output, "wrote");
    let a_home = env.orch.run(task("printenv HOME", SessionPolicy::reuse(a.session_id.clone()))).await.unwrap();
    let a_home = a_home.output.trim_start_matches("HOME=").to_owned();
    assert!(Path::new(&a_home).join("note.txt").exists());
    env.orch.run(task("remember a-only", SessionPolicy::reuse(a.session_id.clone()))).await.unwrap();
    let a_who = env.orch.run(task("whoami", SessionPolicy::reuse(a.session_id.clone()))).await.unwrap();

    let b = env
        .orch
        .run(task(
            "read-home",
            SessionPolicy::FreshSession { reuse_warm_sandbox: true, workspace_mode: WorkspaceIsolation::CleanScratch },
        ))
        .await
        .unwrap();
    assert_eq!(b.slot_id, a.slot_id, "the warm slot is reused");
    assert_ne!(b.session_id, a.session_id);
    assert_eq!(b.output, "note=<none>", "HOME was wiped between sessions");
    let b_recall = env.orch.run(task("recall", SessionPolicy::reuse(b.session_id.clone()))).await.unwrap();
    assert_eq!(b_recall.output, "memory=<empty>", "no in-process context bleed");
    let b_who = env.orch.run(task("whoami", SessionPolicy::reuse(b.session_id.clone()))).await.unwrap();
    assert_ne!(pid_of(&a_who.output), pid_of(&b_who.output), "a brand-new agent process");
    let tmp_listing = std::fs::read_dir(Path::new(&a_home).parent().unwrap().join("tmp")).unwrap().count();
    assert_eq!(tmp_listing, 0);

    // A's session was evicted; its capsule is still exportable.
    let gone = env.orch.run(task("recall", SessionPolicy::reuse(a.session_id.clone()))).await.unwrap_err();
    assert_eq!(gone.code, "SESSION_NOT_FOUND");
    let capsule = env.orch.export_capsule(&a.session_id).await.unwrap();
    assert!(capsule.turns.iter().any(|t| t.content.contains("a-only")));

    let status = env.orch.pool_status();
    assert_eq!(status.slots.len(), 1);
    env.orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn fresh_sandbox_is_ephemeral_and_destroyed_on_completion() {
    let env = setup(1, |_, _| {}, None, None);
    let sandbox_count =
        || std::fs::read_dir(&env.base).unwrap().filter_map(Result::ok).filter(|e| e.file_name() != ".meta").count();
    assert_eq!(sandbox_count(), 0);

    let r = env.orch.run(task("printenv HOME", SessionPolicy::fresh_sandbox(SandboxTier::LocalProcess))).await.unwrap();
    let home = PathBuf::from(r.output.trim_start_matches("HOME="));
    assert!(home.starts_with(&env.base));
    assert!(!home.exists(), "sandbox HOME removed from disk");
    assert!(!home.parent().unwrap().exists(), "sandbox root removed from disk");
    assert_eq!(sandbox_count(), 0);
    assert_eq!(env.provider.live_count(), 0);
    assert!(env.orch.pool_status().slots.is_empty());
    let gone = env.orch.run(task("recall", SessionPolicy::reuse(r.session_id.clone()))).await.unwrap_err();
    assert_eq!(gone.code, "SESSION_NOT_FOUND");

    // Fail-closed tier policy: no provider can satisfy Container / multi-tenant.
    let err = env.orch.run(task("x", SessionPolicy::fresh_sandbox(SandboxTier::Container))).await.unwrap_err();
    assert_eq!(err.code, "TIER_POLICY_VIOLATION");
    let err = env.orch.run(task("x", SessionPolicy::fresh_session()).multi_tenant(true)).await.unwrap_err();
    assert_eq!(err.code, "TIER_POLICY_VIOLATION");
    assert_eq!(sandbox_count(), 0);
    env.orch.shutdown(Duration::from_secs(2)).await;
}

fn quota_driver(name: &str) -> CustomCliDriver {
    CustomCliDriver::new(CustomCliConfig::one_shot(
        name,
        "/bin/sh",
        vec![
            "-c".into(),
            "if [ \"$API_KEY\" = \"bad\" ]; then echo '429 RESOURCE_EXHAUSTED: quota exceeded, retry after 30s' >&2; exit 1; fi; echo \"ok key=$API_KEY slot=$SWARM_AUTH_SLOT prompt=$1\"".into(),
            "sh".into(),
            "{prompt}".into(),
        ],
    ))
}

fn slot(id: &str, provider: &str, key: &str) -> AuthSlot {
    let mut env = BTreeMap::new();
    env.insert("API_KEY".to_owned(), key.to_owned());
    AuthSlot {
        id: id.into(),
        provider: provider.into(),
        account: id.into(),
        payer: PayerMode::NativeSubscription,
        env,
        config_env: BTreeMap::new(),
        weight: 1,
    }
}

#[tokio::test]
async fn auth_pool_rotation_budget_and_cross_harness_fallback() {
    let qkind = HarnessKind::Custom("quota".into());
    let pool = AuthPool::new(
        PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 },
        vec![slot("s1", &qkind.as_wire(), "bad"), slot("s2", &qkind.as_wire(), "good")],
    );
    let ledger = UsageLedger::new();
    ledger.set_budget(BudgetScope { tenant: "t1".into(), payer: PayerMode::ManagedApi }, 5_000);
    let env = setup(
        2,
        |_, reg| {
            reg.register(Arc::new(quota_driver("quota")));
        },
        Some(pool),
        Some(ledger),
    );

    // 1. Rotation on 429 / RESOURCE_EXHAUSTED.
    let h = env.orch.submit(TaskRequest::new(qkind.clone(), "hello")).unwrap();
    let r = h.wait().await.unwrap();
    assert_eq!(r.output, "ok key=good slot=s2 prompt=hello");
    assert_eq!(r.auth_slot.as_deref(), Some("s2"));
    let (events, _) = h.subscribe(0);
    assert!(events.iter().any(|e| matches!(&e.kind, SwarmEventKind::QuotaRotated { from_slot, to_slot, .. } if from_slot == "s1" && to_slot == "s2")));
    let status = env.orch.quota_status();
    let s1 = status.auth_slots.iter().find(|s| s.slot_id == "s1").unwrap();
    let cooldown = s1.cooldown_until_ms.expect("s1 cooling down");
    assert!(cooldown <= agent_swarm_core::now_ms() + agent_swarm_quota::MAX_HORIZON_MS);

    // 2. All credential slots exhausted -> fall back to the next harness.
    env.orch.auth_pool().mark_exhausted(
        "s2",
        &agent_swarm_quota::QuotaFrameParser::parse_text(
            "RESOURCE_EXHAUSTED retry after 9999999999999s",
            agent_swarm_core::now_ms(),
        )
        .unwrap(),
        agent_swarm_core::now_ms(),
    );
    let s2 = env.orch.quota_status().auth_slots.into_iter().find(|s| s.slot_id == "s2").unwrap();
    assert!(
        s2.cooldown_until_ms.unwrap() <= agent_swarm_core::now_ms() + agent_swarm_quota::MAX_HORIZON_MS,
        "30-day clamp"
    );
    let h = env.orch.submit(TaskRequest::new(qkind.clone(), "fallback please").with_fallbacks([mock_kind()])).unwrap();
    let r = h.wait().await.unwrap();
    assert_eq!(r.harness, mock_kind());
    assert_eq!(r.output, "echo: fallback please");
    let (events, _) = h.subscribe(0);
    assert!(events.iter().any(|e| matches!(&e.kind, SwarmEventKind::HarnessFallback { to, .. } if *to == mock_kind())));

    // Without a fallback the task fails with RESOURCE_EXHAUSTED.
    let err = env.orch.run(TaskRequest::new(qkind.clone(), "x")).await.unwrap_err();
    assert_eq!(err.code, "RESOURCE_EXHAUSTED");

    // 3. Micro-USD budget enforcement per tenant + payer mode.
    let over = TaskRequest::new(mock_kind(), "spend").with_tenant("t1").with_budget_micro_usd(10_000);
    assert_eq!(env.orch.run(over).await.unwrap_err().code, "BUDGET_EXCEEDED");
    let within = TaskRequest::new(mock_kind(), "spend").with_tenant("t1").with_budget_micro_usd(4_000);
    assert_eq!(env.orch.run(within).await.unwrap().output, "echo: spend");
    let mut native = TaskRequest::new(mock_kind(), "native").with_tenant("t1").with_budget_micro_usd(10_000);
    native.payer = PayerMode::NativeSubscription;
    // H-1: by default (allow_caller_payer = false), an unpooled request cannot bypass the USD budget via caller-supplied payer.
    assert_eq!(env.orch.run(native.clone()).await.unwrap_err().code, "BUDGET_EXCEEDED");
    let opted_ledger = UsageLedger::new();
    opted_ledger.set_budget(BudgetScope { tenant: "t1".into(), payer: PayerMode::ManagedApi }, 5_000);
    let opted_dir = tempfile::tempdir().unwrap();
    let opted_script = CustomCliDriver::write_mock_script(opted_dir.path()).unwrap();
    let mut opted_reg = HarnessRegistry::new();
    opted_reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &opted_script)));
    let opted_provider =
        Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(opted_dir.path().join("sb"))).unwrap());
    let opted_orch = SwarmOrchestrator::builder()
        .registry(opted_reg)
        .provider(opted_provider)
        .ledger(Arc::new(opted_ledger))
        .config(OrchestratorConfig { allow_caller_payer: true, ..OrchestratorConfig::default() })
        .build()
        .unwrap();
    assert!(opted_orch.run(native).await.is_ok(), "subscription payer is not billed against USD budget when enabled");
    opted_orch.shutdown(Duration::from_secs(1)).await;

    let metrics = env.orch.render_metrics();
    assert!(metrics.contains("agent_swarm_quota_rotations_total"));
    assert!(metrics.contains("agent_swarm_harness_fallbacks_total"));
    env.orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn queue_backpressure_and_cancellation() {
    let env = setup(1, |_, _| {}, None, None);
    let busy = env.orch.submit(task("sleep 30", SessionPolicy::fresh_session())).unwrap();
    for _ in 0..200 {
        if env.orch.task(&busy.task_id).is_some_and(|s| s.state == agent_swarm_orchestrator::TaskState::Running) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Cancel propagates to the running agent turn.
    assert!(env.orch.cancel_task(&busy.task_id));
    let err = busy.wait().await.unwrap_err();
    assert_eq!(err.code, "CANCELLED");
    let ok = env.orch.run(task("after cancel", SessionPolicy::fresh_session())).await.unwrap();
    assert_eq!(ok.output, "echo: after cancel");
    env.orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn auth_pool_and_env_secrets_are_redacted_everywhere() {
    let pool_secret = "canary-pool-secret-abcdef123456";
    let req_secret = "canary-request-secret-fedcba654321";
    let custom_kind = HarnessKind::Custom("leak-echo".into());
    let pool = AuthPool::new(PoolStrategy::default(), vec![slot("leak-slot", &custom_kind.as_wire(), pool_secret)]);
    let env = setup(
        1,
        |_, reg| {
            reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
                "leak-echo",
                "/bin/sh",
                vec![
                    "-c".into(),
                    r#"
if [ "$1" = "fail" ]; then
  printf 'fatal leak pool=%s req=%s token=sk-ant-api03-abcdefghijklmnopqrstuvwx\n' "$API_KEY" "$REQ_SECRET" >&2
  exit 2
fi
half=$((${#API_KEY} / 2))
printf '%s\n' "${API_KEY%"${API_KEY#????????}"}"
printf '%s %s sk-proj-0123456789abcdefghij\n' "${API_KEY#????????}" "$REQ_SECRET"
"#
                    .into(),
                    "sh".into(),
                    "{prompt}".into(),
                ],
            ))));
        },
        Some(pool),
        None,
    );

    let mut req = TaskRequest::new(custom_kind.clone(), "emit");
    req.env.insert("REQ_SECRET".into(), req_secret.into());
    assert!(!format!("{req:?}").contains(req_secret));
    let h = env.orch.submit(req).unwrap();
    let res = h.wait().await.unwrap();
    assert!(!res.output.contains(pool_secret), "output leaked pool secret: {}", res.output);
    assert!(!res.output.contains(req_secret), "output leaked req secret: {}", res.output);
    assert!(!res.output.contains("sk-proj-0123456789abcdefghij"));
    assert!(res.output.contains(REDACTED));

    let (events, _) = h.subscribe(0);
    let serialized_events = serde_json::to_string(&events).unwrap();
    assert!(!serialized_events.contains(pool_secret));
    assert!(!serialized_events.contains(req_secret));
    assert!(!serialized_events.contains("sk-proj-0123456789abcdefghij"));

    let cap = env.orch.export_capsule(&res.session_id).await.unwrap();
    let cap_json = serde_json::to_string(&cap).unwrap();
    assert!(!cap_json.contains(pool_secret));
    assert!(!cap_json.contains(req_secret));

    let mut fail_req = TaskRequest::new(custom_kind, "fail");
    fail_req.env.insert("REQ_SECRET".into(), req_secret.into());
    let fh = env.orch.submit(fail_req).unwrap();
    let err = fh.wait().await.unwrap_err();
    assert!(!err.message.contains(pool_secret), "error leaked pool secret: {}", err.message);
    assert!(!err.message.contains(req_secret), "error leaked req secret: {}", err.message);
    assert!(!err.message.contains("sk-ant-api03-abcdefghijklmnopqrstuvwx"));
    let (fevents, _) = fh.subscribe(0);
    let ferr_json = serde_json::to_string(&fevents).unwrap();
    assert!(!ferr_json.contains(pool_secret));
    assert!(!ferr_json.contains(req_secret));

    assert!(LeakRedactor::default().redact("sk-ant-api03-abcdefghijklmnopqrstuvwx").contains(REDACTED));
    env.orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn sentinel_proxy_swaps_surrogates_and_never_exposes_real_secret_to_sandbox() {
    let real_secret = "sk-canary-real-upstream-999988887777";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let seen_headers = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            seen_clone.lock().push(head);
            let body = format!("upstream_echo={real_secret}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::Builder::new().prefix("agent-swarm-sent").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().join("sandboxes");
    let custom_kind = HarnessKind::Custom("proxy-client".into());
    let mut registry = HarnessRegistry::new();
    let client_cmd = format!(
        r#"
set -e
printf 'sandbox_key=%s\n' "$OPENAI_API_KEY"
python3 - "$HTTP_PROXY" "http://127.0.0.1:{}/check" "$OPENAI_API_KEY" << 'PY'
import sys, urllib.parse, http.client
proxy_url, target_url, key = sys.argv[1], sys.argv[2], sys.argv[3]
p = urllib.parse.urlparse(proxy_url)
t = urllib.parse.urlparse(target_url)
conn = http.client.HTTPConnection(p.hostname, p.port, timeout=10)
conn.request("GET", target_url, headers={{"Host": t.netloc, "Authorization": f"Bearer {{key}}", "Connection": "close"}})
resp = conn.getresponse()
body = resp.read().decode("utf-8", "replace")
print(f"status={{resp.status}} body={{body}}")
PY
"#,
        upstream_addr.port()
    );
    registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(
        "proxy-client",
        "/bin/sh",
        vec!["-c".into(), client_cmd],
    ))));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(&base)).unwrap());
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![
            AuthSlot::new("s-proxy", custom_kind.as_wire(), "acct@example.test", PayerMode::NativeSubscription)
                .with_env("OPENAI_API_KEY", real_secret),
        ],
    );
    let cfg = OrchestratorConfig {
        sentinel: OrchestratorSentinelConfig {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            allowed_hosts: Some(vec!["127.0.0.1".into()]),
            allow_private_for_tests: vec!["127.0.0.0/8".parse().unwrap()],
            surrogate_hosts: BTreeMap::from([("OPENAI_API_KEY".into(), vec!["127.0.0.1".into()])]),
            ..OrchestratorSentinelConfig::default()
        },
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(cfg)
        .build()
        .unwrap();
    assert!(orch.sentinel_proxy_url().is_some());

    let res = orch.run(TaskRequest::new(custom_kind, "run proxy check")).await.unwrap();
    assert!(res.output.contains("sandbox_key="), "output: {}", res.output);
    assert!(res.output.contains("status=200"), "output: {}", res.output);
    assert!(!res.output.contains(real_secret));
    assert!(!res.output.contains("swarm_sur_"));
    assert!(res.output.contains(REDACTED));

    let captured = seen_headers.lock().clone();
    assert_eq!(captured.len(), 1);
    assert!(
        captured[0].contains(&format!("Authorization: Bearer {real_secret}")),
        "upstream did not receive swapped real credential: {}",
        captured[0]
    );
    assert!(!captured[0].contains("swarm_sur_"));
    assert!(orch.sentinel_stats().unwrap().swapped >= 1);

    let _ = srv.await;
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn reuse_session_tracks_auth_leases_and_rotates_on_slot_cooldown() {
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-reuse-auth").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().join("sandboxes");
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mut registry = HarnessRegistry::new();
    registry.register(Arc::new(CustomCliDriver::mock_agent(MOCK, &script)));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(&base)).unwrap());

    let pool = AuthPool::new(
        PoolStrategy::ExhaustFirst { switch_at_pct: 95.0 },
        vec![slot("auth-1", &mock_kind().as_wire(), "k1"), slot("auth-2", &mock_kind().as_wire(), "k2")],
    );
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 1,
            max_slots: 2,
        }],
        slot_wait_timeout_ms: 15_000,
        default_task_timeout_ms: 30_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(registry)
        .provider(provider)
        .auth_pool(Arc::new(pool))
        .config(cfg)
        .build()
        .unwrap();

    // First fresh turn binds auth-1.
    let first = orch.run(task("remember papaya", SessionPolicy::fresh_session())).await.unwrap();
    assert_eq!(first.auth_slot.as_deref(), Some("auth-1"));

    // Reuse turn MUST acquire a lease on auth-1 (total_leases increments from 1 -> 2).
    let second = orch.run(task("recall", SessionPolicy::reuse(first.session_id.clone()))).await.unwrap();
    assert_eq!(second.output, "memory=papaya");
    assert_eq!(second.auth_slot.as_deref(), Some("auth-1"));
    let status = orch.quota_status();
    let s1 = status.auth_slots.iter().find(|s| s.slot_id == "auth-1").unwrap();
    assert_eq!(s1.total_leases, 2, "reuse turn must track auth lease");
    assert_eq!(s1.in_flight, 0, "auth lease must be released after reuse turn");

    // Put auth-1 into cooldown -> next reuse turn must rotate cleanly via capsule to auth-2.
    let now = agent_swarm_core::now_ms();
    let frame = agent_swarm_quota::QuotaFrame::from_delay(60_000, now, "cooldown test");
    orch.auth_pool().mark_exhausted("auth-1", &frame, now);

    let rotated = orch.run(task("recall", SessionPolicy::reuse(first.session_id.clone()))).await.unwrap();
    assert_eq!(rotated.auth_slot.as_deref(), Some("auth-2"));
    assert!(
        rotated.output.contains("remember papaya"),
        "capsule handoff should preserve prior memory across auth rotation: {}",
        rotated.output
    );
    assert!(rotated.fence > first.fence, "rotating to a new session advances fence");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn cancelled_slot_creation_releases_pending_capacity() {
    use agent_swarm_core::{ProcessSpec, SandboxHandle, SandboxSpec, SwarmError};
    use agent_swarm_sandbox::{ExecOutput, SandboxProvider};
    use async_trait::async_trait;
    use tokio::sync::Notify;

    #[derive(Debug)]
    struct BlockingCreateProvider {
        inner: LocalProcessProvider,
        block_first: std::sync::atomic::AtomicBool,
        entered: Arc<Notify>,
    }

    #[async_trait]
    impl SandboxProvider for BlockingCreateProvider {
        fn name(&self) -> &'static str {
            "blocking-local"
        }
        fn tier(&self) -> SandboxTier {
            self.inner.tier()
        }
        async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle, SwarmError> {
            if self.block_first.swap(false, std::sync::atomic::Ordering::SeqCst) {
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

    let dir =
        tempfile::Builder::new().prefix("agent-swarm-cancel-create").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::mock_agent(MOCK, &script)));
    let entered = Arc::new(Notify::new());
    let provider = Arc::new(BlockingCreateProvider {
        inner: LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap(),
        block_first: std::sync::atomic::AtomicBool::new(true),
        entered: Arc::clone(&entered),
    });
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: mock_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 1,
        }],
        slot_wait_timeout_ms: 10_000,
        default_task_timeout_ms: 20_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().unwrap();

    // Start first task which blocks inside provider.create() while holding pending_creates = 1 (max_slots = 1).
    let first = orch.submit(task("hello", SessionPolicy::fresh_session())).unwrap();
    entered.notified().await;
    assert!(orch.cancel_task(&first.task_id));
    let err = first.wait().await.unwrap_err();
    assert_eq!(err.code, "CANCELLED");

    // If pending_creates leaked, this second task would time out waiting for capacity on max_slots = 1.
    let second = orch.run(task("after cancelled create", SessionPolicy::fresh_session())).await.unwrap();
    assert_eq!(second.output, "echo: after cancelled create");
    orch.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn acp_v1_rotates_auth_slots_on_terminal_quota_banner_and_empty_stderr_and_preserves_reset_window() {
    use agent_swarm_harnesses::{AcpV1Config, AcpV1Driver};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let dir_a = dir.path().join("profiles/slot-a");
    let dir_b = dir.path().join("profiles/slot-b");
    let dir_c = dir.path().join("profiles/slot-c");
    for d in [&dir_a, &dir_b, &dir_c] {
        std::fs::create_dir_all(d).unwrap();
    }
    let log_file = dir.path().join("calls.log");
    let script = dir.path().join("acp_agent.py");
    std::fs::write(
        &script,
        format!(
            r#"import json, os, sys
profile = ""
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--profile-dir" and i + 1 < len(args):
        profile = os.path.basename(args[i + 1])
with open({log_path:?}, "a", encoding="utf-8") as fh:
    fh.write(profile + "\n")
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}}}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": f"sess-{{profile}}"}}}}), flush=True)
    elif method == "session/prompt":
        if profile == "slot-a":
            for chunk in [
                "Individual quota reached. Please upgrade your subscription ",
                "to increase your limits. Resets in 65h27m58s.",
            ]:
                print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "sess-slot-a", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": chunk}}}}}}}}), flush=True)
        elif profile == "slot-c":
            sys.stderr.write("transport error (ResourceExhausted, HTTP 429): quota reached; resets in 3h\n")
            sys.stderr.flush()
        else:
            out = json.dumps({{"decision": "hold", "slot": profile}})
            print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": f"sess-{{profile}}", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": out}}}}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
"#,
            log_path = log_file.to_string_lossy(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(AcpV1Driver::new(AcpV1Config::new(
        "/usr/bin/python3",
        ["-u", script.to_str().unwrap(), "--profile-dir", "${AGENT_PROFILE_DIR}"],
    ))));
    let pool = Arc::new(AuthPool::new(
        PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 },
        vec![
            AuthSlot::new("slot-a", "acp_v1", "acct-a", PayerMode::NativeSubscription)
                .with_config_env("AGENT_PROFILE_DIR", dir_a.to_string_lossy().into_owned()),
            AuthSlot::new("slot-c", "acp_v1", "acct-c", PayerMode::NativeSubscription)
                .with_config_env("AGENT_PROFILE_DIR", dir_c.to_string_lossy().into_owned()),
            AuthSlot::new("slot-b", "acp_v1", "acct-b", PayerMode::NativeSubscription)
                .with_config_env("AGENT_PROFILE_DIR", dir_b.to_string_lossy().into_owned()),
        ],
    ));
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
    let cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::LocalProcess,
            min_warm: 0,
            max_slots: 4,
        }],
        default_task_timeout_ms: 20_000,
        ..OrchestratorConfig::default()
    };
    let orch = SwarmOrchestrator::builder()
        .registry(reg)
        .provider(provider)
        .auth_pool(Arc::clone(&pool))
        .config(cfg)
        .build()
        .unwrap();

    let make_req = |prompt: &str| {
        let mut r = TaskRequest::new(HarnessKind::AcpV1, prompt);
        r.policy = SessionPolicy::fresh_session();
        r
    };

    let handle = orch.submit(make_req("run cycle 1")).unwrap();
    let (backlog, mut rx) = handle.subscribe(0);
    let res1 = handle.wait().await.unwrap();
    assert_eq!(res1.output, r#"{"decision": "hold", "slot": "slot-b"}"#);
    assert_eq!(res1.auth_slot.as_deref(), Some("slot-b"));

    let mut rotations = Vec::new();
    for ev in backlog {
        if let SwarmEventKind::QuotaRotated { from_slot, to_slot, .. } = ev.kind {
            rotations.push((from_slot, to_slot));
        }
    }
    while let Ok(ev) = rx.try_recv() {
        if let SwarmEventKind::QuotaRotated { from_slot, to_slot, .. } = ev.kind {
            rotations.push((from_slot, to_slot));
        }
    }
    assert_eq!(rotations, vec![("slot-a".to_owned(), "slot-c".to_owned()), ("slot-c".to_owned(), "slot-b".to_owned())]);

    let now_ms =
        u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap();
    let statuses = pool.status(now_ms);
    let st_a = statuses.iter().find(|s| s.slot_id == "slot-a").unwrap();
    let st_c = statuses.iter().find(|s| s.slot_id == "slot-c").unwrap();
    let st_b = statuses.iter().find(|s| s.slot_id == "slot-b").unwrap();
    assert!(!st_a.healthy && st_a.cooldown_until_ms.unwrap_or(0) >= now_ms + 65 * 3600 * 1_000);
    assert!(!st_c.healthy && st_c.cooldown_until_ms.unwrap_or(0) >= now_ms + 170 * 60 * 1_000);
    assert!(st_b.healthy);

    // Second task goes straight to slot-b without touching cooling-down slots.
    let res2 = orch.run(make_req("run cycle 2")).await.unwrap();
    assert_eq!(res2.auth_slot.as_deref(), Some("slot-b"));
    let calls: Vec<String> = std::fs::read_to_string(&log_file).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(calls, vec!["slot-a", "slot-c", "slot-b", "slot-b"]);
    orch.shutdown(Duration::from_secs(2)).await;
}
