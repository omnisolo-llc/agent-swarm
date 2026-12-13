//! # agent-swarm-orchestrator
//!
//! [`SwarmOrchestrator`] combines:
//!
//! * [`warm_pool::WarmPoolManager`] — min/max warm sandbox slots per
//!   `(harness, tier)`, LRU eviction, deterministic slot reset, drain.
//! * [`router::SessionPolicyRouter`] — exact caller-controlled
//!   `ReuseSession` / `FreshSession` / `FreshSandbox` semantics.
//! * [`queue::PriorityQueue`] — bounded priority queue with backpressure and
//!   cancellation of queued work.
//! * Quota-aware load balancing: sticky session -> capability/tier filter ->
//!   quota-eligible credential slot + KV-prefix affinity -> least-loaded warm
//!   slot -> queue, with ordered cross-harness fallback.

pub mod config;
pub mod orchestrator;
pub mod queue;
pub mod router;
pub mod task;
pub mod tiered_mode;
pub mod warm_pool;

pub use config::{OrchestratorConfig, OrchestratorSentinelConfig, WarmPoolSpec};
pub use orchestrator::{MaintenanceReport, PoolStatus, QuotaStatusView, SwarmOrchestrator, SwarmOrchestratorBuilder};
pub use queue::PriorityQueue;
pub use router::{RouteDecision, SessionLookup, SessionPolicyRouter};
pub use task::{TaskHandle, TaskSnapshot, TaskState};
pub use tiered_mode::{
    OrchestratorModeConfig, OrchestratorPipelinePlan, QuotaLifecycleDriver, QuotaProbeExecutor, RoleTierRule,
    StageAssignment, TieredTaskDispatcher, WorkflowRole,
};
pub use warm_pool::{SlotSnapshot, SlotState, WarmPoolManager};
