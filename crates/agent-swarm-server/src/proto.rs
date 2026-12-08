//! Protobuf wire types (`agent-swarm-proto`) plus server-side orchestrator
//! status conversions.

pub use agent_swarm_proto::*;

use agent_swarm_orchestrator::task::{TaskSnapshot, TaskState};
use agent_swarm_orchestrator::warm_pool::SlotState;
use agent_swarm_orchestrator::{PoolStatus, QuotaStatusView};

/// Convert [`TaskState`] to Protobuf enum value.
pub fn task_state_to_pb(s: TaskState) -> i32 {
    match s {
        TaskState::Queued => pb::TaskState::Queued as i32,
        TaskState::Running => pb::TaskState::Running as i32,
        TaskState::Completed => pb::TaskState::Completed as i32,
        TaskState::Failed => pb::TaskState::Failed as i32,
        TaskState::Cancelled => pb::TaskState::Cancelled as i32,
    }
}

/// Convert [`SlotState`] to Protobuf enum value.
pub fn slot_state_to_pb(s: SlotState) -> i32 {
    match s {
        SlotState::Idle => pb::SlotState::Idle as i32,
        SlotState::Busy => pb::SlotState::Busy as i32,
        SlotState::Draining => pb::SlotState::Draining as i32,
    }
}

/// Convert [`TaskSnapshot`] into [`pb::TaskStatusResponse`].
pub fn task_snapshot_to_pb(snap: &TaskSnapshot) -> pb::TaskStatusResponse {
    pb::TaskStatusResponse {
        task_id: snap.task_id.0.clone(),
        state: task_state_to_pb(snap.state),
        result: snap.result.as_ref().map(task_result_to_pb),
        error: snap.error.as_ref().map(|e| pb::ApiError { code: e.code.clone(), message: e.message.clone() }),
    }
}

/// Convert [`PoolStatus`] into [`pb::PoolStatus`].
pub fn pool_status_to_pb(p: &PoolStatus) -> pb::PoolStatus {
    pb::PoolStatus {
        slots: p
            .slots
            .iter()
            .map(|s| pb::SlotStatus {
                slot_id: s.slot_id.0.clone(),
                harness: Some(harness_to_pb(&s.harness)),
                tier: tier_to_pb(s.tier),
                state: slot_state_to_pb(s.state),
                session_id: s.session_id.as_ref().map(|id| id.0.clone()),
                tasks_served: s.tasks_served,
                dedicated: s.dedicated,
            })
            .collect(),
        queue_depth: p.queue_depth as u64,
        live_sessions: p.live_sessions as u64,
    }
}

/// Convert [`QuotaStatusView`] into [`pb::QuotaStatus`].
pub fn quota_status_to_pb(q: &QuotaStatusView) -> pb::QuotaStatus {
    pb::QuotaStatus {
        auth_slots: q
            .auth_slots
            .iter()
            .map(|s| pb::AuthSlotStatus {
                slot_id: s.slot_id.clone(),
                provider: s.provider.clone(),
                account: s.account.clone(),
                payer: payer_to_pb(s.payer),
                used_pct: s.used_pct,
                cooldown_until_ms: s.cooldown_until_ms,
                reset_at_ms: s.reset_at_ms,
                in_flight: s.in_flight,
                total_leases: s.total_leases,
                exhaustions: s.exhaustions,
                healthy: s.healthy,
            })
            .collect(),
        ledger: q
            .ledger
            .iter()
            .map(|e| pb::ScopeSnapshot {
                scope: Some(pb::BudgetScope { tenant: e.scope.tenant.clone(), payer: payer_to_pb(e.scope.payer) }),
                budget_micro_usd: e.budget_micro_usd,
                remaining_micro_usd: e.remaining_micro_usd,
                reserved_micro_usd: e.reserved_micro_usd,
                spent_micro_usd: e.spent_micro_usd,
                input_tokens: e.input_tokens,
                output_tokens: e.output_tokens,
                cached_input_tokens: e.cached_input_tokens,
                tasks: e.tasks,
            })
            .collect(),
    }
}
