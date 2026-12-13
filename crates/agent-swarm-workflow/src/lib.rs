//! Task decomposition DAGs, a persistent lease-locked shared task queue, a teammate
//! pub/sub mesh and a bounded multi-agent plan-deliberation state machine.

pub mod dag;
pub mod deliberation;
pub mod error;
pub mod mesh;
pub mod store;

pub use dag::{DagTaskSpec, TaskDag};
pub use deliberation::{
    CritiqueVerdict, Deliberation, DeliberationConfig, DeliberationPhase, DeliberationTurn, TurnKind,
};
pub use error::{Result, WorkflowError};
pub use mesh::{
    LocalBroadcastMesh, MeshEvent, MeshSubscription, MeshTopic, TOPIC_ALERTS, TOPIC_DELIBERATION, TOPIC_TASKS,
    TeammateMesh,
};
pub use store::{ClaimedTask, PlanProgress, SqliteTaskQueueStore, TaskQueueStore, TaskRecord, TaskStatus};
