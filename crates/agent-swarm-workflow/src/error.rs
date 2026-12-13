//! Typed errors shared by every module in this crate.

/// Every fallible operation in this crate returns this error type.
#[derive(Debug, thiserror::Error)]
pub enum WorkflowError {
    /// The task graph failed fail-closed validation.
    #[error("invalid task DAG: {0}")]
    InvalidDag(String),
    /// A plan with this id has already been enqueued.
    #[error("duplicate plan: {0}")]
    DuplicatePlan(String),
    /// A task with this id already exists in the queue.
    #[error("duplicate task: {0}")]
    DuplicateTask(String),
    /// The referenced plan or task does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// The agent does not currently hold the lease on the task.
    #[error("agent {agent_id} does not hold the lease on task {task_id}")]
    NotLeaseHolder {
        /// Task being mutated.
        task_id: String,
        /// Agent that attempted the mutation.
        agent_id: String,
    },
    /// A caller-supplied argument was rejected.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The SQLite storage layer failed.
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    /// JSON (de)serialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// A mesh event was rejected.
    #[error("mesh error: {0}")]
    Mesh(String),
    /// The requested deliberation action is not legal in the current phase.
    #[error("action `{action}` is not allowed in phase `{phase}`")]
    InvalidPhase {
        /// Attempted action.
        action: &'static str,
        /// Phase the session was in.
        phase: String,
    },
    /// A deliberation policy (cross-family critic, duplicate vote, ...) was violated.
    #[error("deliberation policy violation: {0}")]
    PolicyViolation(String),
    /// The deliberation exceeded its configured time budget.
    #[error("deliberation timed out")]
    TimedOut,
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, WorkflowError>;
