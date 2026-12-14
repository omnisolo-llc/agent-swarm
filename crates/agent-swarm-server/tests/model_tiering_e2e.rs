//! Zero-mock loopback TCP HTTP integration tests for model tiering (`L1`..`L4`),
//! lowest-cost-first sorting, Orchestrator Mode workflow planning, and
//! reset-time prewarm / recovery-probe scheduler endpoints.

use agent_swarm_core::{HarnessKind, PayerMode};
use agent_swarm_orchestrator::{OrchestratorModeConfig, TieredTaskDispatcher};
use agent_swarm_quota::{ModelCatalog, PlanQuotaBucket};
use agent_swarm_server::config::{DaemonConfig, ModelTieringConfig};
use agent_swarm_server::{AppState, router};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "0123456789abcdef-tiering-test-token";

fn sample_plan_buckets(now_ms: u64) -> Vec<PlanQuotaBucket> {
    vec![
        PlanQuotaBucket {
            plan_id: "plan-alpha".into(),
            bucket_id: "opus".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["claude-opus-5.5-max".into(), "claude-opus-5.5-medium".into()],
            remaining_pct: 60.0,
            reset_at_epoch_ms: Some(now_ms + 3 * 3_600_000),
            window_duration_ms: Some(5 * 3_600_000),
            cooldown_until_epoch_ms: None,
            active_sessions: 0,
            max_concurrent: 4,
            enabled: true,
            cost_multiplier: 1.0,
        },
        PlanQuotaBucket {
            plan_id: "plan-alpha".into(),
            bucket_id: "neon".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["gemini-4-neon-xhigh".into(), "gemini-4-neon-high".into(), "gemini-4-neon-medium".into()],
            remaining_pct: 55.0,
            reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
            window_duration_ms: Some(5 * 3_600_000),
            cooldown_until_epoch_ms: None,
            active_sessions: 0,
            max_concurrent: 4,
            enabled: true,
            cost_multiplier: 1.0,
        },
        PlanQuotaBucket {
            plan_id: "plan-alpha".into(),
            bucket_id: "hydrogen".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["gemini-4-hydrogen-high".into(), "gemini-4-hydrogen-low".into()],
            remaining_pct: 90.0,
            reset_at_epoch_ms: Some(now_ms + 4 * 3_600_000),
            window_duration_ms: Some(5 * 3_600_000),
            cooldown_until_epoch_ms: None,
            active_sessions: 0,
            max_concurrent: 2,
            enabled: true,
            cost_multiplier: 1.0,
        },
        PlanQuotaBucket {
            plan_id: "codex-plan".into(),
            bucket_id: "codex-shared".into(),
            harness: HarnessKind::Codex,
            payer: PayerMode::NativeSubscription,
            models: vec![
                "gpt-6.3-astra-xhigh".into(),
                "gpt-6.3-astra-high".into(),
                "gpt-6.2-sol-high".into(),
                "gpt-6.2-sol-medium".into(),
                "gpt-6-luna-max".into(),
            ],
            remaining_pct: 80.0,
            reset_at_epoch_ms: Some(now_ms + 60_000),
            window_duration_ms: Some(5 * 3_600_000),
            cooldown_until_epoch_ms: None,
            active_sessions: 0,
            max_concurrent: 6,
            enabled: true,
            cost_multiplier: 1.0,
        },
    ]
}

#[tokio::test]
async fn model_tiering_orchestrator_mode_and_reset_scheduler_http_e2e() {
    let now = 1_765_000_000_000u64;
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-tiering-it").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut mode = OrchestratorModeConfig::standard_plan_execute_review();
    mode.reset_scheduler.max_jitter_ms = 0;
    mode.reset_scheduler.post_reset_prewarm_delay_ms = 5_000;

    let cfg = DaemonConfig {
        state_dir: Some(dir.path().to_path_buf()),
        model_tiering: Some(ModelTieringConfig {
            catalog: ModelCatalog::default_artificial_analysis_index(),
            orchestrator_mode: mode,
            plan_buckets: sample_plan_buckets(now),
        }),
        ..DaemonConfig::default()
    };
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

    // 1. Unauthenticated request is rejected (fail closed).
    let unauth = http.get(format!("{base}/v1/models/tiers")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    // 2. GET /v1/models/tiers lists L1..L4 sorted lowest-cost-first.
    let resp = http.get(format!("{base}/v1/models/tiers")).header("authorization", &auth).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let tiers_body: Value = resp.json().await.unwrap();
    assert_eq!(tiers_body["tiers"]["l4"][0]["model_id"], "gemini-4-neon-xhigh");
    assert_eq!(tiers_body["tiers"]["l3"][0]["model_id"], "gpt-6.2-sol-high");
    assert_eq!(tiers_body["tiers"]["l2"][0]["model_id"], "gemini-4-hydrogen-high");
    assert_eq!(tiers_body["tiers"]["l1"][0]["model_id"], "gpt-6-luna-max");
    assert_eq!(tiers_body["utilization"]["enabled_bucket_count"], 4);

    // 3. POST /v1/models/plan-workflow plans L4 planner, L2 executors, and L3 reviewer.
    let resp = http
        .post(format!("{base}/v1/models/plan-workflow"))
        .header("authorization", &auth)
        .json(&json!({ "executor_count": 3, "now_ms": now }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let wf: Value = resp.json().await.unwrap();
    assert_eq!(wf["planner"]["decision"]["outcome"], "selected");
    assert_eq!(wf["planner"]["decision"]["primary"]["tier"], "l4");
    assert_eq!(wf["executors"].as_array().unwrap().len(), 3);
    assert_eq!(wf["reviewer"]["decision"]["outcome"], "selected");
    assert_eq!(wf["reviewer"]["decision"]["primary"]["tier"], "l3");

    // 4. POST /v1/models/select with explicit L1 chooses gpt-6-luna-max (cheapest L1).
    let resp = http
        .post(format!("{base}/v1/models/select"))
        .header("authorization", &auth)
        .json(&json!({ "tier": "l1", "strategy": "lowest_cost_first", "now_ms": now }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let sel: Value = resp.json().await.unwrap();
    assert_eq!(sel["primary"]["model_id"], "gpt-6-luna-max");

    // 5. POST /v1/quota/scheduler/tick after codex-shared reset (+5s) emits PrewarmWindow ping using gpt-6-luna-max.
    let resp = http
        .post(format!("{base}/v1/quota/scheduler/tick"))
        .header("authorization", &auth)
        .json(&json!({ "now_ms": now + 65_000 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let tick: Value = resp.json().await.unwrap();
    let actions = tick["actions"].as_array().unwrap();
    assert!(
        actions.iter().any(|a| {
            a["action"] == "prewarm_window" && a["bucket_id"] == "codex-shared" && a["ping_model"] == "gpt-6-luna-max"
        }),
        "expected prewarm_window for codex-shared, got {actions:?}"
    );

    // 6. Verify direct TieredTaskDispatcher accessor works with custom DaemonConfig.
    let _disp: &Arc<TieredTaskDispatcher> = orch.tiered_dispatcher();
    orch.shutdown(Duration::from_secs(2)).await;
}
