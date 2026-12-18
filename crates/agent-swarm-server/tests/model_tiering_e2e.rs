//! Zero-mock loopback TCP HTTP integration tests for model tiering (`L1`..`L4`),
//! lowest-cost-first sorting, Orchestrator Mode workflow planning, and
//! reset-time prewarm / recovery-probe scheduler endpoints.

use agent_swarm_core::{HarnessKind, PayerMode};
use agent_swarm_orchestrator::{OrchestratorModeConfig, TieredTaskDispatcher};
use agent_swarm_quota::{ModelCatalog, ModelSpec, PlanQuotaBucket, TierScoreThresholds};
use agent_swarm_server::AppState;
use agent_swarm_server::config::{DaemonConfig, ModelTieringConfig};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "0123456789abcdef-tiering-test-token";

fn sample_neutral_catalog() -> ModelCatalog {
    ModelCatalog {
        source: "operator-test-catalog".into(),
        thresholds: TierScoreThresholds::default(),
        models: vec![
            ModelSpec {
                model_id: "model-n-xhigh".into(),
                family: "family-gamma".into(),
                aliases: vec![],
                intelligence_score: 62.0,
                input_usd_per_m: 3.00,
                output_usd_per_m: 15.00,
                est_cost_per_task_usd: Some(6.44),
                tier_override: None,
                reasoning_effort: Some("xhigh".into()),
            },
            ModelSpec {
                model_id: "model-a-xhigh".into(),
                family: "family-alpha".into(),
                aliases: vec![],
                intelligence_score: 64.0,
                input_usd_per_m: 8.00,
                output_usd_per_m: 40.00,
                est_cost_per_task_usd: Some(6.13),
                tier_override: None,
                reasoning_effort: Some("xhigh".into()),
            },
            ModelSpec {
                model_id: "model-s-high".into(),
                family: "family-alpha".into(),
                aliases: vec![],
                intelligence_score: 52.0,
                input_usd_per_m: 1.75,
                output_usd_per_m: 10.00,
                est_cost_per_task_usd: Some(2.40),
                tier_override: None,
                reasoning_effort: Some("high".into()),
            },
            ModelSpec {
                model_id: "model-n-high".into(),
                family: "family-gamma".into(),
                aliases: vec![],
                intelligence_score: 58.0,
                input_usd_per_m: 3.00,
                output_usd_per_m: 15.00,
                est_cost_per_task_usd: Some(3.80),
                tier_override: None,
                reasoning_effort: Some("high".into()),
            },
            ModelSpec {
                model_id: "model-o-max".into(),
                family: "family-beta".into(),
                aliases: vec![],
                intelligence_score: 59.0,
                input_usd_per_m: 4.00,
                output_usd_per_m: 20.00,
                est_cost_per_task_usd: Some(10.04),
                tier_override: None,
                reasoning_effort: Some("max".into()),
            },
            ModelSpec {
                model_id: "model-a-high".into(),
                family: "family-alpha".into(),
                aliases: vec![],
                intelligence_score: 59.0,
                input_usd_per_m: 8.00,
                output_usd_per_m: 40.00,
                est_cost_per_task_usd: Some(4.10),
                tier_override: None,
                reasoning_effort: Some("high".into()),
            },
            ModelSpec {
                model_id: "model-h-high".into(),
                family: "family-gamma".into(),
                aliases: vec![],
                intelligence_score: 46.0,
                input_usd_per_m: 0.75,
                output_usd_per_m: 3.50,
                est_cost_per_task_usd: Some(0.95),
                tier_override: None,
                reasoning_effort: Some("high".into()),
            },
            ModelSpec {
                model_id: "model-s-medium".into(),
                family: "family-alpha".into(),
                aliases: vec![],
                intelligence_score: 45.0,
                input_usd_per_m: 1.75,
                output_usd_per_m: 10.00,
                est_cost_per_task_usd: Some(1.40),
                tier_override: None,
                reasoning_effort: Some("medium".into()),
            },
            ModelSpec {
                model_id: "model-n-medium".into(),
                family: "family-gamma".into(),
                aliases: vec![],
                intelligence_score: 49.0,
                input_usd_per_m: 3.00,
                output_usd_per_m: 15.00,
                est_cost_per_task_usd: Some(2.10),
                tier_override: None,
                reasoning_effort: Some("medium".into()),
            },
            ModelSpec {
                model_id: "model-o-medium".into(),
                family: "family-beta".into(),
                aliases: vec![],
                intelligence_score: 48.0,
                input_usd_per_m: 4.00,
                output_usd_per_m: 20.00,
                est_cost_per_task_usd: Some(4.80),
                tier_override: None,
                reasoning_effort: Some("medium".into()),
            },
            ModelSpec {
                model_id: "model-l-max".into(),
                family: "family-alpha".into(),
                aliases: vec![],
                intelligence_score: 28.0,
                input_usd_per_m: 0.25,
                output_usd_per_m: 1.50,
                est_cost_per_task_usd: Some(0.18),
                tier_override: None,
                reasoning_effort: Some("max".into()),
            },
            ModelSpec {
                model_id: "model-h-low".into(),
                family: "family-gamma".into(),
                aliases: vec![],
                intelligence_score: 32.0,
                input_usd_per_m: 0.75,
                output_usd_per_m: 3.50,
                est_cost_per_task_usd: Some(0.32),
                tier_override: None,
                reasoning_effort: Some("low".into()),
            },
        ],
    }
}

fn sample_plan_buckets(now_ms: u64) -> Vec<PlanQuotaBucket> {
    vec![
        PlanQuotaBucket {
            plan_id: "plan-alpha".into(),
            bucket_id: "bucket-beta".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["model-o-max".into(), "model-o-medium".into()],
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
            bucket_id: "bucket-gamma-1".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["model-n-xhigh".into(), "model-n-high".into(), "model-n-medium".into()],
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
            bucket_id: "bucket-gamma-2".into(),
            harness: HarnessKind::AcpV1,
            payer: PayerMode::NativeSubscription,
            models: vec!["model-h-high".into(), "model-h-low".into()],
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
            plan_id: "plan-shared".into(),
            bucket_id: "bucket-shared".into(),
            harness: HarnessKind::Codex,
            payer: PayerMode::NativeSubscription,
            models: vec![
                "model-a-xhigh".into(),
                "model-a-high".into(),
                "model-s-high".into(),
                "model-s-medium".into(),
                "model-l-max".into(),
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
    let real_now = agent_swarm_core::now_ms();
    // Place bucket-shared reset 5s in the past so the real server clock makes PrewarmWindow due.
    let now = real_now.saturating_sub(66_000);
    let dir =
        tempfile::Builder::new().prefix("agent-swarm-tiering-it").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut mode = OrchestratorModeConfig::standard_plan_execute_review();
    mode.reset_scheduler.max_jitter_ms = 0;
    mode.reset_scheduler.post_reset_prewarm_delay_ms = 5_000;

    let cfg = DaemonConfig {
        state_dir: Some(dir.path().to_path_buf()),
        model_tiering: Some(ModelTieringConfig {
            catalog: sample_neutral_catalog(),
            orchestrator_mode: mode,
            plan_buckets: sample_plan_buckets(now),
        }),
        ..DaemonConfig::default()
    };
    let orch = cfg.build().await.unwrap();
    const ADMIN_TOKEN: &str = "admin-token-0123456789abcdef";
    let app = agent_swarm_server::router_with_options(
        AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(TOKEN)) },
        agent_swarm_server::RouterOptions {
            admin_token: Some(Arc::from(ADMIN_TOKEN)),
            require_explicit_admin_token: true,
            ..Default::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");
    let admin_auth = format!("Bearer {ADMIN_TOKEN}");

    // 1. Unauthenticated request is rejected (fail closed).
    let unauth = http.get(format!("{base}/v1/models/tiers")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    // 2. GET /v1/models/tiers lists L1..L4 sorted lowest-cost-first.
    let resp = http.get(format!("{base}/v1/models/tiers")).header("authorization", &auth).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let tiers_body: Value = resp.json().await.unwrap();
    assert_eq!(tiers_body["tiers"]["l4"][0]["model_id"], "model-n-xhigh");
    assert_eq!(tiers_body["tiers"]["l3"][0]["model_id"], "model-s-high");
    assert_eq!(tiers_body["tiers"]["l2"][0]["model_id"], "model-h-high");
    assert_eq!(tiers_body["tiers"]["l1"][0]["model_id"], "model-l-max");
    assert_eq!(tiers_body["utilization"]["enabled_bucket_count"], 4);

    // 3. POST /v1/models/plan-workflow plans L4 planner, L2 executors, and L3 reviewer.
    let resp = http
        .post(format!("{base}/v1/models/plan-workflow"))
        .header("authorization", &auth)
        .json(&json!({ "executor_count": 3 }))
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

    // 4. POST /v1/models/select with explicit L1 chooses model-l-max (cheapest L1).
    let resp = http
        .post(format!("{base}/v1/models/select"))
        .header("authorization", &auth)
        .json(&json!({ "tier": "l1", "strategy": "lowest_cost_first" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let sel: Value = resp.json().await.unwrap();
    assert_eq!(sel["primary"]["model_id"], "model-l-max");

    // 5a. Shared data-plane token is forbidden from mutating tiering/scheduler state (H-10).
    let forbidden = http
        .post(format!("{base}/v1/quota/scheduler/tick"))
        .header("authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);
    let forbidden_buckets = http
        .post(format!("{base}/v1/models/buckets"))
        .header("authorization", &auth)
        .json(&json!({ "buckets": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_buckets.status(), 403);

    // 5b. Admin token ticking with spoofed `now_ms: u64::MAX` ignores caller clock and uses real server clock.
    let resp = http
        .post(format!("{base}/v1/quota/scheduler/tick"))
        .header("authorization", &admin_auth)
        .json(&json!({ "now_ms": u64::MAX }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let tick: Value = resp.json().await.unwrap();
    assert!(tick["evaluated_at_ms"].as_u64().unwrap() < u64::MAX - 1_000_000);
    let actions = tick["actions"].as_array().unwrap();
    assert!(
        actions.iter().any(|a| {
            a["action"] == "prewarm_window" && a["bucket_id"] == "bucket-shared" && a["ping_model"] == "model-l-max"
        }),
        "expected prewarm_window for bucket-shared, got {actions:?}"
    );

    // 6. Verify direct TieredTaskDispatcher accessor works with custom DaemonConfig.
    let _disp: &Arc<TieredTaskDispatcher> = orch.tiered_dispatcher();
    orch.shutdown(Duration::from_secs(2)).await;
}
