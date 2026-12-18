//! HTTP handlers for model tiering (`L1`..`L4`), Orchestrator Mode workflow
//! planning (`Planner` / `Executor` / `Reviewer`), live multi-plan quota
//! updates, and reset-time prewarm / recovery-probe ticks.

use crate::{ApiError, CallerScope, ServerState, api_err_from_swarm};
use agent_swarm_core::now_ms;
use agent_swarm_orchestrator::{OrchestratorPipelinePlan, WorkflowRole};
use agent_swarm_quota::{
    ModelCatalog, ModelCostBasis, ModelTier, PlanQuotaBucket, PlanUtilizationSummary, ProbeEvaluation,
    ScheduledQuotaAction, TierFallbackDirection, TierRoutingStrategy, TierSelectionDecision,
};
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Response for `GET /v1/models/tiers`.
#[derive(Debug, Serialize)]
pub struct ModelTiersResponse {
    /// Catalog source tag.
    pub source: String,
    /// Cost metric used for sorting inside each tier.
    pub cost_basis: ModelCostBasis,
    /// Models grouped by tier (`l1`..`l4`), each sorted lowest-cost-first.
    pub tiers: BTreeMap<ModelTier, Vec<TieredCatalogEntry>>,
    /// Live multi-plan utilization and waste-risk report.
    pub utilization: PlanUtilizationSummary,
}

/// Concise catalog row returned per tier.
#[derive(Debug, Serialize)]
pub struct TieredCatalogEntry {
    /// Canonical model identifier.
    pub model_id: String,
    /// Model family.
    pub family: String,
    /// Composite intelligence score.
    pub intelligence_score: f64,
    /// Standard 3:1 blended price per 1M tokens (USD).
    pub blended_usd_per_m: f64,
    /// Optional estimated cost per reasoning task (USD).
    pub est_cost_per_task_usd: Option<f64>,
    /// Optional reasoning effort label.
    pub reasoning_effort: Option<String>,
}

/// Request body for `POST /v1/models/select`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectModelRequest {
    /// Explicit tier (`l1`..`l4`). Ignored when `role` is provided.
    #[serde(default)]
    pub tier: Option<ModelTier>,
    /// Workflow role (`planner`, `architect`, `executor`, `reviewer`, `verifier`, `triage`).
    #[serde(default)]
    pub role: Option<WorkflowRole>,
    /// Optional fallback direction override (used when `tier` is requested directly).
    #[serde(default)]
    pub fallback: Option<TierFallbackDirection>,
    /// Optional routing strategy override.
    #[serde(default)]
    pub strategy: Option<TierRoutingStrategy>,
    /// Optional model family to avoid (e.g. cross-family review diversity).
    #[serde(default)]
    pub avoid_family: Option<String>,
    /// Ignored on server routes (always uses server wall clock); retained for wire compatibility.
    #[serde(default)]
    pub now_ms: Option<u64>,
}

/// Request body for `POST /v1/models/plan-workflow`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanWorkflowRequest {
    /// Number of parallel execution subtasks to assign (`default = 1`).
    #[serde(default = "default_one")]
    pub executor_count: usize,
    /// Ignored on server routes (always uses server wall clock); retained for wire compatibility.
    #[serde(default)]
    pub now_ms: Option<u64>,
}

fn default_one() -> usize {
    1
}

/// Request body for `POST /v1/models/buckets`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateBucketsRequest {
    /// Full replacement list of live plan quota buckets.
    pub buckets: Vec<PlanQuotaBucket>,
    /// Ignored on mutating routes (always uses server wall clock).
    #[serde(default)]
    pub now_ms: Option<u64>,
}

/// Request body for `POST /v1/quota/scheduler/tick`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerTickRequest {
    /// Ignored on mutating routes (always uses server wall clock).
    #[serde(default)]
    pub now_ms: Option<u64>,
}

/// Response for `POST /v1/quota/scheduler/tick` and `probe-result`.
#[derive(Debug, Serialize)]
pub struct SchedulerActionsResponse {
    /// Timestamp evaluated.
    pub evaluated_at_ms: u64,
    /// Actions ready for execution by the caller or background lifecycle driver.
    pub actions: Vec<ScheduledQuotaAction>,
}

/// Request body for `POST /v1/quota/scheduler/probe-result`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordProbeResultRequest {
    /// Plan identifier.
    pub plan_id: String,
    /// Bucket identifier.
    pub bucket_id: String,
    /// Evaluated probe result (`quota_available`, `still_exhausted`, `transient_probe_error`).
    pub evaluation: ProbeEvaluation,
    /// Ignored on mutating routes (always uses server wall clock).
    #[serde(default)]
    pub now_ms: Option<u64>,
}

fn require_admin(caller: &CallerScope) -> Result<(), ApiError> {
    if matches!(caller, CallerScope::Admin) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "operator admin credential is required for global tiering/scheduler mutations",
        ))
    }
}

fn format_tiers(catalog: &ModelCatalog, basis: ModelCostBasis) -> BTreeMap<ModelTier, Vec<TieredCatalogEntry>> {
    catalog
        .grouped_by_tier(basis)
        .into_iter()
        .map(|(tier, specs)| {
            let rows = specs
                .into_iter()
                .map(|s| TieredCatalogEntry {
                    model_id: s.model_id.clone(),
                    family: s.family.clone(),
                    intelligence_score: s.intelligence_score,
                    blended_usd_per_m: s.blended_usd_per_m(),
                    est_cost_per_task_usd: s.est_cost_per_task_usd,
                    reasoning_effort: s.reasoning_effort.clone(),
                })
                .collect();
            (tier, rows)
        })
        .collect()
}

pub(crate) async fn get_model_tiers(State(state): State<ServerState>) -> Json<ModelTiersResponse> {
    let disp = state.orchestrator.tiered_dispatcher();
    let catalog = disp.catalog();
    let cfg = disp.config();
    let ts = now_ms();
    Json(ModelTiersResponse {
        source: catalog.source.clone(),
        cost_basis: cfg.cost_basis,
        tiers: format_tiers(&catalog, cfg.cost_basis),
        utilization: disp.utilization_report(ts),
    })
}

pub(crate) async fn select_model(
    State(state): State<ServerState>,
    Json(req): Json<SelectModelRequest>,
) -> Json<TierSelectionDecision> {
    let disp = state.orchestrator.tiered_dispatcher();
    let ts = now_ms();
    let decision = if let Some(role) = req.role {
        disp.select_for_role(role, req.avoid_family, ts)
    } else {
        let tier = req.tier.unwrap_or(ModelTier::L2);
        disp.select_for_tier(tier, req.fallback, req.strategy, req.avoid_family, ts)
    };
    Json(decision)
}

pub(crate) async fn plan_workflow(
    State(state): State<ServerState>,
    Json(req): Json<PlanWorkflowRequest>,
) -> Json<OrchestratorPipelinePlan> {
    let disp = state.orchestrator.tiered_dispatcher();
    let ts = now_ms();
    Json(disp.plan_workflow(req.executor_count.clamp(1, 64), ts))
}

pub(crate) async fn update_buckets(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Json(req): Json<UpdateBucketsRequest>,
) -> Result<Json<PlanUtilizationSummary>, ApiError> {
    require_admin(&caller)?;
    let disp = state.orchestrator.tiered_dispatcher();
    disp.try_update_buckets(req.buckets).map_err(|e| api_err_from_swarm(&state.orchestrator, e))?;
    Ok(Json(disp.utilization_report(now_ms())))
}

pub(crate) async fn scheduler_tick(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    _req: Option<Json<SchedulerTickRequest>>,
) -> Result<Json<SchedulerActionsResponse>, ApiError> {
    require_admin(&caller)?;
    let disp = state.orchestrator.tiered_dispatcher();
    let ts = now_ms();
    let actions = disp.tick_scheduler(ts);
    Ok(Json(SchedulerActionsResponse { evaluated_at_ms: ts, actions }))
}

pub(crate) async fn record_probe_result(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Json(req): Json<RecordProbeResultRequest>,
) -> Result<Json<SchedulerActionsResponse>, ApiError> {
    require_admin(&caller)?;
    let disp = state.orchestrator.tiered_dispatcher();
    let ts = now_ms();
    let actions = disp.record_probe_result(&req.plan_id, &req.bucket_id, req.evaluation, ts);
    Ok(Json(SchedulerActionsResponse { evaluated_at_ms: ts, actions }))
}
