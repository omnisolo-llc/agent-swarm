//! The swarm orchestrator: glue between policy routing, warm pool, quota and harnesses.

use crate::config::OrchestratorConfig;
use crate::queue::PriorityQueue;
use crate::router::{RouteDecision, SessionLookup, SessionPolicyRouter};
use crate::task::{TaskHandle, TaskRecord, TaskSnapshot};
use crate::warm_pool::{SlotRecord, SlotSnapshot, SlotState, WarmPoolManager, WorkspaceKey};
use agent_swarm_core::{
    FenceCounter, FenceToken, HarnessKind, IsolationMode, LossReport, NetworkMode, PayerMode, ProcessSpec, Result,
    SandboxHandle, SandboxSpec, SandboxTier, SessionCapsule, SessionId, SlotId, SwarmError, SwarmEvent, SwarmEventKind,
    TaskId, TaskRequest, TaskResult, TaskStatus, WorkspaceIsolation, collect_env_secrets, now_ms,
};
use agent_swarm_harnesses::redact::{scrub_capsule, scrub_error};
use agent_swarm_harnesses::{AgentHarnessDriver, HarnessRegistry, SessionContext, SessionSupervisor, TurnOutcome};
use agent_swarm_quota::{
    AuthPool, BudgetScope, KvPrefixRouter, MetricsRegistry, PoolStrategy, QuotaFrame, QuotaFrameParser, Reservation,
    ScopeSnapshot, SlotLease, SlotStatus, UsageLedger, render_prometheus,
};
use agent_swarm_sandbox::{
    LeakRedactor, MIN_SECRET_LEN, SandboxProcessWrapper, SandboxProvider, SentinelConfig, SentinelHandle,
    SentinelProxy, SentinelStats, new_surrogate_token,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, broadcast};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Pool status view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatus {
    /// Slots.
    pub slots: Vec<SlotSnapshot>,
    /// Tasks waiting in the queue.
    pub queue_depth: usize,
    /// Live sessions.
    pub live_sessions: usize,
}

/// Quota status view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaStatusView {
    /// Credential slots.
    pub auth_slots: Vec<SlotStatus>,
    /// Budget ledger.
    pub ledger: Vec<ScopeSnapshot>,
}

/// Result of one maintenance pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    /// Sessions whose agent process died.
    pub dead_sessions: usize,
    /// Idle sessions evicted by TTL.
    pub idle_evicted: usize,
    /// Warm slots created.
    pub warmed: usize,
    /// Unhealthy slots destroyed.
    pub unhealthy_slots: usize,
    /// Orphan sandboxes reaped by providers.
    pub orphans_reaped: usize,
}

struct SessionEntry {
    supervisor: Arc<SessionSupervisor>,
    slot_id: SlotId,
    harness: HarnessKind,
    fence: FenceToken,
    auth_slot: Option<String>,
    payer: Option<PayerMode>,
    last_used_ms: u64,
    busy: bool,
    shared_session: bool,
}

type SharedCreateKey = (HarnessKind, SandboxTier, Option<String>, WorkspaceKey);

#[derive(Default)]
struct State {
    pool: WarmPoolManager,
    sessions: HashMap<SessionId, SessionEntry>,
    capsules: HashMap<SessionId, SessionCapsule>,
    capsule_order: VecDeque<SessionId>,
    pending_creates: HashMap<HarnessKind, usize>,
    pending_shared_creates: HashMap<SharedCreateKey, usize>,
}

struct QueuedTask {
    req: TaskRequest,
    record: Arc<TaskRecord>,
}

#[derive(Default)]
struct Tasks {
    map: HashMap<TaskId, Arc<TaskRecord>>,
    order: VecDeque<TaskId>,
}

/// Builder for [`SwarmOrchestrator`].
#[derive(Default)]
pub struct SwarmOrchestratorBuilder {
    registry: HarnessRegistry,
    providers: Vec<Arc<dyn SandboxProvider>>,
    auth_pool: Option<Arc<AuthPool>>,
    ledger: Option<Arc<UsageLedger>>,
    config: OrchestratorConfig,
}

impl SwarmOrchestratorBuilder {
    /// Harness registry.
    #[must_use]
    pub fn registry(mut self, registry: HarnessRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Add a sandbox provider.
    #[must_use]
    pub fn provider(mut self, provider: Arc<dyn SandboxProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// Credential pool.
    #[must_use]
    pub fn auth_pool(mut self, pool: Arc<AuthPool>) -> Self {
        self.auth_pool = Some(pool);
        self
    }

    /// Usage ledger.
    #[must_use]
    pub fn ledger(mut self, ledger: Arc<UsageLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Configuration.
    #[must_use]
    pub fn config(mut self, config: OrchestratorConfig) -> Self {
        self.config = config;
        self
    }

    /// Build and start the dispatcher (requires a Tokio runtime).
    pub fn build(self) -> Result<Arc<SwarmOrchestrator>> {
        if self.providers.is_empty() {
            return Err(SwarmError::InvalidRequest("at least one sandbox provider is required".into()));
        }
        let mut providers = self.providers;
        providers.sort_by_key(|p| p.tier());
        let cfg = self.config;
        let auth_pool = self.auth_pool.unwrap_or_else(|| Arc::new(AuthPool::new(PoolStrategy::default(), Vec::new())));

        let mut surrogates = HashMap::new();
        let mut sentinel_secrets = Vec::new();
        let mut sentinel_proxy_url = None;
        let sentinel_handle = if cfg.sentinel.enabled {
            let mut scfg = SentinelConfig {
                listen: cfg.sentinel.listen,
                allowed_hosts: cfg.sentinel.allowed_hosts.clone(),
                read_only_hosts: cfg.sentinel.read_only_hosts.clone(),
                allow_private_for_tests: cfg.sentinel.allow_private_for_tests.clone(),
                ..SentinelConfig::default()
            };
            if let Some(blocked) = &cfg.sentinel.blocked_domains {
                scfg.blocked_domains = blocked.clone();
            }
            let allowlisted = scfg.allowed_hosts.as_ref().is_some_and(|h| !h.is_empty());
            for (slot_id, env_key, real_val) in auth_pool.slot_env_entries() {
                if real_val.len() < MIN_SECRET_LEN || real_val.bytes().any(|b| b.is_ascii_control() || b == b' ') {
                    continue;
                }
                let scoped_hosts = cfg.sentinel.surrogate_hosts.get(&env_key).filter(|h| !h.is_empty()).cloned();
                if scoped_hosts.is_none() && !allowlisted {
                    continue;
                }
                let sur = new_surrogate_token();
                surrogates.insert((slot_id, env_key), sur.clone());
                sentinel_secrets.push(sur.clone());
                sentinel_secrets.push(real_val.clone());
                if let Some(hosts) = scoped_hosts {
                    scfg = scfg.with_surrogate(sur, real_val, hosts);
                } else {
                    scfg.surrogates.insert(sur, real_val);
                }
            }
            let handle = SentinelProxy::bind_in_runtime(scfg)?;
            sentinel_proxy_url = Some(
                cfg.sentinel
                    .advertise_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| handle.proxy_url()),
            );
            Some(handle)
        } else {
            None
        };

        let initial_secret_version = auth_pool.secret_version();
        let mut initial_secrets = auth_pool.secret_values();
        initial_secrets.extend(sentinel_secrets.iter().cloned());
        let initial_redactor = LeakRedactor::new(initial_secrets);

        let orch = Arc::new(SwarmOrchestrator {
            kv: KvPrefixRouter::new(cfg.kv_prefix_bytes),
            queue: PriorityQueue::new(cfg.queue_capacity),
            permits: Arc::new(Semaphore::new(cfg.max_concurrent.max(1))),
            registry: self.registry,
            providers,
            auth_pool,
            ledger: self.ledger.unwrap_or_else(|| Arc::new(UsageLedger::new())),
            metrics: Arc::new(MetricsRegistry::default()),
            state: Mutex::new(State::default()),
            tasks: Mutex::new(Tasks::default()),
            slot_freed: Notify::new(),
            fences: FenceCounter::default(),
            sentinel: Mutex::new(sentinel_handle),
            surrogates,
            sentinel_proxy_url,
            sentinel_secrets,
            base_redactor: Mutex::new((initial_secret_version, initial_redactor)),
            cfg,
        });
        let dispatcher = Arc::clone(&orch);
        tokio::spawn(async move { dispatcher.dispatch_loop().await });
        Ok(orch)
    }
}

/// The swarm orchestrator.
pub struct SwarmOrchestrator {
    cfg: OrchestratorConfig,
    registry: HarnessRegistry,
    providers: Vec<Arc<dyn SandboxProvider>>,
    auth_pool: Arc<AuthPool>,
    ledger: Arc<UsageLedger>,
    kv: KvPrefixRouter,
    metrics: Arc<MetricsRegistry>,
    state: Mutex<State>,
    tasks: Mutex<Tasks>,
    queue: PriorityQueue<QueuedTask>,
    permits: Arc<Semaphore>,
    slot_freed: Notify,
    fences: FenceCounter,
    sentinel: Mutex<Option<SentinelHandle>>,
    surrogates: HashMap<(String, String), String>,
    sentinel_proxy_url: Option<String>,
    sentinel_secrets: Vec<String>,
    base_redactor: Mutex<(u64, LeakRedactor)>,
}

impl std::fmt::Debug for SwarmOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmOrchestrator")
            .field("harnesses", &self.registry.kinds())
            .field("providers", &self.providers.iter().map(|p| p.name().to_owned()).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Detect a quota-exhaustion frame in a harness error.
fn quota_frame(err: &SwarmError) -> Option<QuotaFrame> {
    match err {
        SwarmError::QuotaExhausted { retry_after_ms } => Some(QuotaFrame {
            retry_after_ms: retry_after_ms.unwrap_or(60_000),
            reset_at_ms: now_ms() + retry_after_ms.unwrap_or(60_000),
            clamped: false,
            reason: "quota exhausted".into(),
        }),
        SwarmError::Harness(msg) | SwarmError::Protocol(msg) => QuotaFrameParser::parse_text(msg, now_ms()),
        _ => None,
    }
}

enum SlotPlan {
    Picked(crate::warm_pool::Pick),
    Create,
    EvictThenCreate(SlotId),
    Wait,
}

impl SwarmOrchestrator {
    /// Start building an orchestrator.
    pub fn builder() -> SwarmOrchestratorBuilder {
        SwarmOrchestratorBuilder::default()
    }

    /// Credential pool.
    pub fn auth_pool(&self) -> &Arc<AuthPool> {
        &self.auth_pool
    }

    /// Usage ledger.
    pub fn ledger(&self) -> &Arc<UsageLedger> {
        &self.ledger
    }

    /// Metrics registry.
    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    /// Configuration.
    pub fn config(&self) -> &OrchestratorConfig {
        &self.cfg
    }

    /// Embedded Sentinel egress proxy URL when enabled.
    pub fn sentinel_proxy_url(&self) -> Option<&str> {
        self.sentinel_proxy_url.as_deref()
    }

    /// Snapshot of embedded Sentinel proxy statistics when enabled.
    pub fn sentinel_stats(&self) -> Option<SentinelStats> {
        self.sentinel.lock().as_ref().map(SentinelHandle::stats)
    }

    fn base_redactor(&self) -> LeakRedactor {
        let current_version = self.auth_pool.secret_version();
        {
            let cache = self.base_redactor.lock();
            if cache.0 == current_version {
                return cache.1.clone();
            }
        }
        let mut secrets = self.auth_pool.secret_values();
        secrets.extend(self.sentinel_secrets.iter().cloned());
        let rebuilt = LeakRedactor::new(secrets);
        let mut cache = self.base_redactor.lock();
        if current_version >= cache.0 {
            *cache = (current_version, rebuilt.clone());
        }
        rebuilt
    }

    fn redactor_for(&self, req: Option<&TaskRequest>) -> LeakRedactor {
        let base = self.base_redactor();
        let Some(req) = req else {
            return base;
        };
        if req.env.is_empty() {
            return base;
        }
        let extra = collect_env_secrets(&req.env);
        if extra.is_empty() { base } else { base.with_secrets(extra) }
    }

    // ----------------------------------------------------------------- submit

    /// Enqueue a task (fails fast with `QUEUE_FULL` under backpressure).
    pub fn submit(&self, req: TaskRequest) -> Result<TaskHandle> {
        let redactor = self.redactor_for(Some(&req));
        if req.prompt.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("prompt must not be empty".into()));
        }
        if !req.harness_chain().iter().any(|h| self.registry.get(h).is_some()) {
            return Err(SwarmError::InvalidRequest(format!("no registered driver for harness `{}`", req.harness)));
        }
        let record = Arc::new(TaskRecord::new(req.task_id.clone(), self.cfg.task_event_capacity, redactor.clone()));
        {
            let mut tasks = self.tasks.lock();
            if tasks.map.contains_key(&req.task_id) {
                return Err(SwarmError::InvalidRequest(format!("duplicate task id `{}`", req.task_id)));
            }
            tasks.map.insert(req.task_id.clone(), Arc::clone(&record));
            tasks.order.push_back(req.task_id.clone());
        }
        let priority = req.priority;
        let task_id = req.task_id.clone();
        match self.queue.push(priority, QueuedTask { req, record: Arc::clone(&record) }) {
            Ok(position) => {
                record.emit(SwarmEventKind::Queued { position });
                self.metrics.inc_counter("agent_swarm_tasks_submitted_total", &[], 1);
                self.trim_tasks();
                Ok(TaskHandle { task_id, record })
            }
            Err(e) => {
                let mut tasks = self.tasks.lock();
                tasks.map.remove(&task_id);
                tasks.order.retain(|t| t != &task_id);
                self.metrics.inc_counter("agent_swarm_tasks_rejected_total", &[("reason", e.code())], 1);
                Err(scrub_error(&redactor, e))
            }
        }
    }

    /// Submit and wait for the result.
    pub async fn run(&self, req: TaskRequest) -> std::result::Result<TaskResult, crate::task::TaskError> {
        let handle = self.submit(req)?;
        handle.wait().await
    }

    fn trim_tasks(&self) {
        let mut tasks = self.tasks.lock();
        while tasks.order.len() > self.cfg.finished_task_retention {
            let Some(oldest) = tasks.order.front().cloned() else { break };
            let terminal = tasks.map.get(&oldest).is_none_or(|r| r.state().is_terminal());
            if !terminal {
                break;
            }
            tasks.order.pop_front();
            tasks.map.remove(&oldest);
        }
    }

    /// Task snapshot.
    pub fn task(&self, id: &TaskId) -> Option<TaskSnapshot> {
        self.tasks.lock().map.get(id).map(|r| r.snapshot())
    }

    /// Handle for an existing task.
    pub fn task_handle(&self, id: &TaskId) -> Option<TaskHandle> {
        self.tasks.lock().map.get(id).map(|r| TaskHandle { task_id: id.clone(), record: Arc::clone(r) })
    }

    /// Replay task events after `after_seq` and follow live ones.
    pub fn subscribe(&self, id: &TaskId, after_seq: u64) -> Option<(Vec<SwarmEvent>, broadcast::Receiver<SwarmEvent>)> {
        self.tasks.lock().map.get(id).map(|r| r.subscribe(after_seq))
    }

    /// Cancel a queued or running task.
    pub fn cancel_task(&self, id: &TaskId) -> bool {
        let Some(record) = self.tasks.lock().map.get(id).cloned() else { return false };
        if record.state().is_terminal() {
            return false;
        }
        record.cancel.cancel();
        if let Some(q) = self.queue.remove_where(|q| &q.record.id == id) {
            q.record.finish(Err(SwarmError::Cancelled));
        }
        true
    }

    /// Cancel the in-flight turn of a session.
    pub fn cancel_session(&self, id: &SessionId) -> bool {
        self.state.lock().sessions.get(id).is_some_and(|e| e.supervisor.cancel())
    }

    // ------------------------------------------------------------- dispatcher

    async fn dispatch_loop(self: Arc<Self>) {
        loop {
            let Ok(permit) = Arc::clone(&self.permits).acquire_owned().await else { return };
            let Some(qt) = self.queue.pop().await else { return };
            if qt.record.cancel.is_cancelled() {
                qt.record.finish(Err(SwarmError::Cancelled));
                continue;
            }
            let me = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                me.execute_task(qt).await;
            });
        }
    }

    async fn execute_task(&self, qt: QueuedTask) {
        let QueuedTask { req, record } = qt;
        record.set_running();
        let timeout_ms = req.timeout_ms.unwrap_or(self.cfg.default_task_timeout_ms);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let outcome = self.execute(&req, &record, deadline, timeout_ms).await;
        let status = match &outcome {
            Ok(_) => "completed",
            Err(SwarmError::Cancelled) => "cancelled",
            Err(_) => "failed",
        };
        self.metrics.inc_counter("agent_swarm_tasks_finished_total", &[("status", status)], 1);
        record.finish(outcome);
        self.trim_tasks();
    }

    async fn execute(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        if record.cancel.is_cancelled() {
            return Err(SwarmError::Cancelled);
        }
        // A reuse target whose agent died is discarded first (its capsule is kept).
        if let agent_swarm_core::SessionPolicy::ReuseSession { session_id, .. } = &req.policy {
            let dead = self.state.lock().sessions.get(session_id).is_some_and(|e| !e.supervisor.is_alive());
            if dead {
                self.discard_session(session_id).await;
            }
        }
        let decision = {
            let st = self.state.lock();
            SessionPolicyRouter::decide(
                req,
                |sid| match st.sessions.get(sid) {
                    Some(e) => SessionLookup::Live { fence: e.fence },
                    None => SessionLookup::Missing,
                },
                |sid| st.capsules.get(sid).cloned(),
            )?
        };
        match decision {
            RouteDecision::Reuse { session_id } => self.run_reuse(req, record, &session_id, deadline, timeout_ms).await,
            other => self.run_fresh(req, record, other, deadline, timeout_ms).await,
        }
    }

    // ----------------------------------------------------------------- reuse

    async fn run_reuse(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        session_id: &SessionId,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        let (sup, slot_id, harness, fence, auth_slot, payer, tier, shared_session) = {
            let mut st = self.state.lock();
            let (sup, slot_id, harness, fence, auth_slot, payer, shared_session) = {
                let entry =
                    st.sessions.get_mut(session_id).ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))?;
                if entry.busy {
                    return Err(SwarmError::SessionBusy(session_id.clone()));
                }
                (
                    Arc::clone(&entry.supervisor),
                    entry.slot_id.clone(),
                    entry.harness.clone(),
                    entry.fence,
                    entry.auth_slot.clone(),
                    entry.payer,
                    entry.shared_session,
                )
            };
            let tier = {
                let slot = st.pool.get_mut(&slot_id).ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))?;
                if !shared_session {
                    if slot.state != SlotState::Idle {
                        return Err(SwarmError::SessionBusy(session_id.clone()));
                    }
                    slot.state = SlotState::Busy;
                }
                slot.tier
            };
            if let Some(entry) = st.sessions.get_mut(session_id) {
                entry.busy = true;
            }
            (sup, slot_id, harness, fence, auth_slot, payer, tier, shared_session)
        };
        record.set_session(session_id);
        record.emit(SwarmEventKind::Routed {
            slot_id: slot_id.clone(),
            harness: harness.clone(),
            tier,
            policy: "reuse_session".into(),
        });
        record.emit(SwarmEventKind::SessionStarted { session_id: session_id.clone(), reused: true });
        let auth_lease = if let Some(ref auth_slot_id) = auth_slot {
            match self.auth_pool.acquire_slot(auth_slot_id, now_ms()) {
                Ok(lease) => Some(lease),
                Err(SwarmError::QuotaExhausted { .. }) => {
                    // Bound credential slot entered cooldown since the previous
                    // turn: carry context into a fresh session on a healthy
                    // credential slot via a capsule.
                    let capsule = sup.export_capsule(fence).await.ok();
                    self.release_slot(&slot_id, Some(session_id));
                    self.discard_session(session_id).await;
                    let decision = RouteDecision::Fresh {
                        session_id: session_id.clone(),
                        reuse_warm_sandbox: true,
                        workspace_mode: WorkspaceIsolation::CleanScratch,
                        import: capsule,
                    };
                    return self
                        .run_fresh_inner(
                            req,
                            record,
                            decision,
                            deadline,
                            timeout_ms,
                            Some((auth_slot_id.clone(), "bound credential slot cooling down".into())),
                        )
                        .await;
                }
                Err(err) => {
                    self.release_slot(&slot_id, Some(session_id));
                    return Err(err);
                }
            }
        } else {
            None
        };
        let reservation = match self.reserve(req, payer) {
            Ok(r) => r,
            Err(e) => {
                if let Some(ref lease) = auth_lease {
                    self.auth_pool.release(lease);
                }
                self.finish_session_turn(&slot_id, session_id, shared_session);
                return Err(e);
            }
        };
        let outcome = self.run_turn(record, &sup, &req.prompt, deadline, timeout_ms).await;
        if let Some(ref lease) = auth_lease {
            self.auth_pool.release(lease);
        }
        match outcome {
            Ok(turn) => {
                self.ledger.commit(reservation, &turn.usage);
                self.store_capsule(&sup, fence).await;
                {
                    let mut st = self.state.lock();
                    if let Some(e) = st.sessions.get_mut(session_id) {
                        e.last_used_ms = now_ms();
                    }
                    if let Some(s) = st.pool.get_mut(&slot_id) {
                        s.tasks_served += 1;
                        s.last_used_ms = now_ms();
                    }
                }
                self.finish_session_turn(&slot_id, session_id, shared_session);
                Ok(self.result(req, record, session_id, &slot_id, harness, tier, turn, fence, auth_slot, None))
            }
            Err(err) => {
                self.ledger.release(reservation);
                let frame = auth_slot.as_ref().and_then(|_| quota_frame(&err));
                if let (Some(slot), Some(frame)) = (auth_slot.as_ref(), frame) {
                    // Credential exhausted mid-session: carry context into a fresh
                    // session on the next credential slot via a capsule.
                    self.auth_pool.mark_exhausted(slot, &frame, now_ms());
                    let capsule = sup.export_capsule(fence).await.ok();
                    self.finish_session_turn(&slot_id, session_id, shared_session);
                    self.discard_session(session_id).await;
                    let decision = match req.isolation_mode {
                        Some(IsolationMode::PerSessionMicroVm) => RouteDecision::Dedicated {
                            session_id: session_id.clone(),
                            min_tier: req.effective_min_tier(),
                            teardown_on_complete: true,
                            import: capsule,
                        },
                        Some(IsolationMode::SharedSandbox) => RouteDecision::Shared {
                            session_id: session_id.clone(),
                            min_tier: req.effective_min_tier(),
                            workspace_mode: WorkspaceIsolation::CleanScratch,
                            import: capsule,
                        },
                        None if shared_session => RouteDecision::Shared {
                            session_id: session_id.clone(),
                            min_tier: req.effective_min_tier(),
                            workspace_mode: WorkspaceIsolation::CleanScratch,
                            import: capsule,
                        },
                        None => RouteDecision::Fresh {
                            session_id: session_id.clone(),
                            reuse_warm_sandbox: true,
                            workspace_mode: WorkspaceIsolation::CleanScratch,
                            import: capsule,
                        },
                    };
                    return self
                        .run_fresh_inner(
                            req,
                            record,
                            decision,
                            deadline,
                            timeout_ms,
                            Some((slot.clone(), frame.reason)),
                        )
                        .await;
                }
                self.finish_session_turn(&slot_id, session_id, shared_session);
                if !sup.is_alive() {
                    self.discard_session(session_id).await;
                }
                Err(err)
            }
        }
    }

    // ----------------------------------------------------------------- fresh

    async fn run_fresh(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        decision: RouteDecision,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        self.run_fresh_inner(req, record, decision, deadline, timeout_ms, None).await
    }

    #[allow(clippy::too_many_lines)]
    async fn run_fresh_inner(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        decision: RouteDecision,
        deadline: Instant,
        timeout_ms: u64,
        mut exhausted_from: Option<(String, String)>,
    ) -> Result<TaskResult> {
        let (session_id, reuse_warm, workspace_mode, mut import, dedicated, shared, teardown, min_tier) = match decision
        {
            RouteDecision::Fresh { session_id, reuse_warm_sandbox, workspace_mode, import } => {
                (session_id, reuse_warm_sandbox, workspace_mode, import, false, false, false, req.effective_min_tier())
            }
            RouteDecision::Shared { session_id, min_tier, workspace_mode, import } => {
                (session_id, true, workspace_mode, import, false, true, false, min_tier)
            }
            RouteDecision::Dedicated { session_id, min_tier, teardown_on_complete, import } => (
                session_id,
                false,
                WorkspaceIsolation::CleanScratch,
                import,
                true,
                false,
                teardown_on_complete,
                min_tier,
            ),
            RouteDecision::Reuse { session_id } => return Err(SwarmError::SessionBusy(session_id)),
        };
        let workspace: WorkspaceKey = (workspace_mode, req.workspace.clone());
        let mut last_err: Option<SwarmError> = None;
        let mut previous: Option<HarnessKind> = None;

        for harness in req.harness_chain() {
            let Some(driver) = self.registry.get(&harness) else { continue };
            if !driver.capabilities().satisfies(&req.required_capabilities) {
                last_err = Some(SwarmError::NoCapacity(format!("harness `{harness}` lacks required capabilities")));
                continue;
            }
            if let Some(prev) = previous.replace(harness.clone()) {
                let reason = last_err.as_ref().map_or_else(|| "unavailable".to_owned(), ToString::to_string);
                record.emit(SwarmEventKind::HarnessFallback { from: prev, to: harness.clone(), reason });
                self.metrics.inc_counter("agent_swarm_harness_fallbacks_total", &[("to", &harness.as_wire())], 1);
            }
            let wire = harness.as_wire();
            let pooled = self.auth_pool.has_provider(&wire);
            let attempts = if pooled {
                self.auth_pool.status(now_ms()).iter().filter(|s| s.provider == wire).count() + 1
            } else {
                1
            };

            for _attempt in 0..attempts {
                if record.cancel.is_cancelled() {
                    return Err(SwarmError::Cancelled);
                }
                let lease: Option<SlotLease> = if pooled {
                    match self.auth_pool.acquire(&wire, now_ms()) {
                        Ok(lease) => Some(lease),
                        Err(e @ SwarmError::QuotaExhausted { .. }) => {
                            last_err = Some(e);
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    None
                };
                if let (Some((from, reason)), Some(lease)) = (exhausted_from.take(), lease.as_ref()) {
                    record.emit(SwarmEventKind::QuotaRotated {
                        from_slot: from,
                        to_slot: lease.slot_id.clone(),
                        reason,
                    });
                    self.metrics.inc_counter("agent_swarm_quota_rotations_total", &[("provider", &wire)], 1);
                }
                let payer = lease.as_ref().map(|l| l.payer);
                let reservation = match self.reserve(req, payer) {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(l) = &lease {
                            self.auth_pool.release(l);
                        }
                        return Err(e);
                    }
                };
                let slot_id = if shared {
                    match self
                        .obtain_shared_slot(&harness, min_tier, req, &workspace, &session_id, &record.cancel, deadline)
                        .await
                    {
                        Ok(id) => id,
                        Err(e) => {
                            if let Some(l) = &lease {
                                self.auth_pool.release(l);
                            }
                            self.ledger.release(reservation);
                            if matches!(e, SwarmError::NoCapacity(_)) {
                                last_err = Some(e);
                                break;
                            }
                            return Err(e);
                        }
                    }
                } else {
                    match self
                        .obtain_slot(
                            &harness,
                            min_tier,
                            req,
                            dedicated,
                            reuse_warm,
                            &workspace,
                            &record.cancel,
                            deadline,
                            timeout_ms,
                        )
                        .await
                    {
                        Ok(id) => id,
                        Err(e) => {
                            if let Some(l) = &lease {
                                self.auth_pool.release(l);
                            }
                            self.ledger.release(reservation);
                            if matches!(e, SwarmError::NoCapacity(_)) {
                                last_err = Some(e);
                                break;
                            }
                            return Err(e);
                        }
                    }
                };
                if record.cancel.is_cancelled() {
                    self.ledger.release(reservation);
                    if let Some(l) = &lease {
                        self.auth_pool.release(l);
                    }
                    if shared {
                        self.release_shared_reservation(&slot_id, &session_id);
                    } else {
                        self.retire_slot(&slot_id, dedicated).await;
                    }
                    return Err(SwarmError::Cancelled);
                }

                let mut session_handle_override: Option<SandboxHandle> = None;
                let mut shared_cleanup: Option<(Arc<dyn SandboxProvider>, SandboxHandle)> = None;
                if shared {
                    let (provider, base_handle) = {
                        let st = self.state.lock();
                        let Some(slot) = st.pool.get(&slot_id) else {
                            drop(st);
                            self.ledger.release(reservation);
                            if let Some(l) = &lease {
                                self.auth_pool.release(l);
                            }
                            return Err(SwarmError::Sandbox(format!("slot `{slot_id}` vanished")));
                        };
                        (Arc::clone(&slot.provider), slot.handle.clone())
                    };
                    match provider.prepare_session(&base_handle, session_id.as_str()).await {
                        Ok(scoped) => {
                            session_handle_override = Some(scoped);
                            shared_cleanup = Some((provider, base_handle));
                        }
                        Err(e) => {
                            self.release_shared_reservation(&slot_id, &session_id);
                            self.ledger.release(reservation);
                            if let Some(l) = &lease {
                                self.auth_pool.release(l);
                            }
                            return Err(e);
                        }
                    }
                    if record.cancel.is_cancelled() {
                        if let Some((p, base)) = shared_cleanup.take() {
                            let _ = p.cleanup_session(&base, session_id.as_str()).await;
                        }
                        self.release_shared_reservation(&slot_id, &session_id);
                        self.ledger.release(reservation);
                        if let Some(l) = &lease {
                            self.auth_pool.release(l);
                        }
                        return Err(SwarmError::Cancelled);
                    }
                }

                let tier = self.state.lock().pool.get(&slot_id).map_or(SandboxTier::LocalProcess, |s| s.tier);
                record.emit(SwarmEventKind::Routed {
                    slot_id: slot_id.clone(),
                    harness: harness.clone(),
                    tier,
                    policy: req.policy.label().into(),
                });

                let started = self
                    .start_session(
                        &driver,
                        &slot_id,
                        &session_id,
                        req,
                        lease.as_ref(),
                        import.as_ref(),
                        session_handle_override.as_ref(),
                    )
                    .await;
                let (sup, report) = match started {
                    Ok(x) => x,
                    Err(e) => {
                        self.ledger.release(reservation);
                        if let Some(l) = &lease {
                            self.auth_pool.release(l);
                        }
                        if shared {
                            if let Some((p, base)) = shared_cleanup.take() {
                                let _ = p.cleanup_session(&base, session_id.as_str()).await;
                            }
                            self.release_shared_reservation(&slot_id, &session_id);
                        } else {
                            self.retire_slot(&slot_id, dedicated).await;
                        }
                        if let (Some(l), Some(frame)) = (&lease, quota_frame(&e)) {
                            self.auth_pool.mark_exhausted(&l.slot_id, &frame, now_ms());
                            exhausted_from = Some((l.slot_id.clone(), frame.reason));
                            last_err = Some(e);
                            continue;
                        }
                        return Err(e);
                    }
                };
                let fence = self.fences.issue();
                {
                    let mut st = self.state.lock();
                    if let Some(slot) = st.pool.get_mut(&slot_id) {
                        if !shared {
                            slot.session = Some(session_id.clone());
                        }
                        slot.dirty = true;
                    }
                    st.sessions.insert(
                        session_id.clone(),
                        SessionEntry {
                            supervisor: Arc::clone(&sup),
                            slot_id: slot_id.clone(),
                            harness: harness.clone(),
                            fence,
                            auth_slot: lease.as_ref().map(|l| l.slot_id.clone()),
                            payer,
                            last_used_ms: now_ms(),
                            busy: true,
                            shared_session: shared,
                        },
                    );
                }
                record.set_session(&session_id);
                record.emit(SwarmEventKind::SessionStarted { session_id: session_id.clone(), reused: false });
                if let Some(report) = &report {
                    record.emit(SwarmEventKind::CapsuleImported { report: report.clone() });
                }

                let outcome = self.run_turn(record, &sup, &req.prompt, deadline, timeout_ms).await;
                match outcome {
                    Ok(turn) => {
                        self.ledger.commit(reservation, &turn.usage);
                        if let Some(l) = &lease {
                            self.auth_pool.release(l);
                        }
                        self.store_capsule(&sup, fence).await;
                        {
                            let mut st = self.state.lock();
                            if let Some(s) = st.pool.get_mut(&slot_id) {
                                s.tasks_served += 1;
                                s.last_used_ms = now_ms();
                            }
                        }
                        if dedicated && teardown {
                            self.finish_session_turn(&slot_id, &session_id, shared);
                            self.discard_session(&session_id).await;
                        } else {
                            self.finish_session_turn(&slot_id, &session_id, shared);
                        }
                        let auth = lease.map(|l| l.slot_id);
                        return Ok(self.result(
                            req,
                            record,
                            &session_id,
                            &slot_id,
                            harness,
                            tier,
                            turn,
                            fence,
                            auth,
                            report,
                        ));
                    }
                    Err(err) => {
                        self.ledger.release(reservation);
                        if let Some(l) = &lease {
                            self.auth_pool.release(l);
                        }
                        if let (Some(l), Some(frame)) = (&lease, quota_frame(&err)) {
                            self.auth_pool.mark_exhausted(&l.slot_id, &frame, now_ms());
                            if let Ok(capsule) = sup.export_capsule(fence).await {
                                if !capsule.turns.is_empty() {
                                    import = Some(capsule);
                                }
                            }
                            self.finish_session_turn(&slot_id, &session_id, shared);
                            self.discard_session(&session_id).await;
                            exhausted_from = Some((l.slot_id.clone(), frame.reason));
                            last_err = Some(SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) });
                            continue;
                        }
                        self.finish_session_turn(&slot_id, &session_id, shared);
                        if (dedicated && teardown) || !sup.is_alive() {
                            self.discard_session(&session_id).await;
                        }
                        return Err(err);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| SwarmError::NoCapacity("no eligible harness".into())))
    }

    #[allow(clippy::too_many_arguments)]
    fn result(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        session_id: &SessionId,
        slot_id: &SlotId,
        harness: HarnessKind,
        tier: SandboxTier,
        turn: TurnOutcome,
        fence: FenceToken,
        auth_slot: Option<String>,
        loss_report: Option<LossReport>,
    ) -> TaskResult {
        TaskResult {
            task_id: req.task_id.clone(),
            session_id: session_id.clone(),
            slot_id: slot_id.clone(),
            harness,
            tier,
            status: TaskStatus::Completed,
            output: turn.text,
            error: None,
            fence,
            usage: turn.usage,
            auth_slot,
            loss_report,
            last_event_seq: record.last_seq(),
        }
    }

    fn reserve(&self, req: &TaskRequest, payer: Option<PayerMode>) -> Result<Reservation> {
        let scope = BudgetScope {
            tenant: req.tenant_id.clone().unwrap_or_else(|| "default".into()),
            payer: payer.unwrap_or(req.payer),
        };
        let amount = req.budget_micro_usd.unwrap_or(self.cfg.default_reservation_micro_usd);
        self.ledger.reserve(&scope, amount)
    }

    // ------------------------------------------------------------------ turn

    async fn run_turn(
        &self,
        record: &TaskRecord,
        sup: &Arc<SessionSupervisor>,
        prompt: &str,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TurnOutcome> {
        let (_, mut rx) = sup.subscribe(sup.last_seq());
        let fut = sup.prompt(prompt);
        tokio::pin!(fut);
        let mut cancel_sent = false;
        let mut timed_out = false;
        let result = loop {
            tokio::select! {
                biased;
                ev = rx.recv() => {
                    if let Ok(ev) = ev {
                        record.emit(ev.kind);
                    }
                }
                r = &mut fut => break r,
                () = record.cancel.cancelled(), if !cancel_sent => {
                    cancel_sent = true;
                    sup.cancel();
                }
                () = tokio::time::sleep_until(deadline), if !timed_out => {
                    timed_out = true;
                    cancel_sent = true;
                    sup.cancel();
                }
            }
        };
        while let Ok(ev) = rx.try_recv() {
            record.emit(ev.kind);
        }
        match result {
            Err(SwarmError::Cancelled) if timed_out => Err(SwarmError::Timeout(timeout_ms)),
            Ok(turn) => {
                if turn.usage != agent_swarm_core::Usage::default() {
                    record.emit(SwarmEventKind::UsageUpdate { usage: turn.usage });
                }
                Ok(turn)
            }
            other => other,
        }
    }

    // ----------------------------------------------------------------- slots

    fn provider_for(&self, min_tier: SandboxTier, multi_tenant: bool) -> Result<Arc<dyn SandboxProvider>> {
        let required = self.cfg.tier_policy.required(min_tier, multi_tenant);
        for p in &self.providers {
            if self.cfg.tier_policy.check(min_tier, multi_tenant, p.tier()).is_ok() {
                return Ok(Arc::clone(p));
            }
        }
        let offered = self.providers.last().map_or(SandboxTier::LocalProcess, |p| p.tier());
        Err(SwarmError::TierPolicyViolation { required, offered })
    }

    fn release_shared_reservation(&self, slot_id: &SlotId, session_id: &SessionId) {
        if let Some(slot) = self.state.lock().pool.get_mut(slot_id) {
            slot.active_sessions.remove(session_id);
        }
        self.slot_freed.notify_waiters();
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_slot(
        &self,
        harness: &HarnessKind,
        provider: Arc<dyn SandboxProvider>,
        req: Option<&TaskRequest>,
        workspace: &WorkspaceKey,
        dedicated: bool,
        shared: bool,
        initial_shared_session: Option<&SessionId>,
        state: SlotState,
    ) -> Result<SlotId> {
        self.create_slot_inner(
            harness,
            provider,
            req,
            workspace,
            dedicated,
            shared,
            initial_shared_session,
            state,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_slot_inner(
        &self,
        harness: &HarnessKind,
        provider: Arc<dyn SandboxProvider>,
        req: Option<&TaskRequest>,
        workspace: &WorkspaceKey,
        dedicated: bool,
        shared: bool,
        initial_shared_session: Option<&SessionId>,
        state: SlotState,
        cancel_guard: Option<(&CancellationToken, Instant, u64)>,
    ) -> Result<SlotId> {
        if let Some((cancel, deadline, timeout_ms)) = cancel_guard {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SwarmError::Timeout(timeout_ms));
            }
        }
        let slot_id = SlotId::random();
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("agent-swarm.slot".to_owned(), slot_id.to_string());
        labels.insert("agent-swarm.harness".to_owned(), harness.as_wire());
        let network = match &self.sentinel_proxy_url {
            Some(proxy_url) => NetworkMode::ProxyOnly { proxy_url: proxy_url.clone() },
            None => NetworkMode::None,
        };
        let tenant_id = req.and_then(|r| r.tenant_id.clone());
        let spec = SandboxSpec {
            sandbox_id: Some(dns_safe_sandbox_id(&slot_id)),
            tenant_id: tenant_id.clone(),
            min_tier: provider.tier(),
            multi_tenant: req.is_some_and(|r| r.multi_tenant),
            source_workspace: workspace.1.clone(),
            workspace_mode: workspace.0,
            network,
            labels,
            isolation_mode: req.and_then(|r| r.isolation_mode).unwrap_or_default(),
            ..SandboxSpec::default()
        };
        let handle = if let Some((cancel, deadline, timeout_ms)) = cancel_guard {
            let spawn_provider = Arc::clone(&provider);
            let cleanup_provider = Arc::clone(&provider);
            let mut create_task = tokio::spawn(async move { spawn_provider.create(&spec).await });
            tokio::select! {
                biased;
                joined = &mut create_task => {
                    let handle = joined.map_err(|e| SwarmError::Sandbox(format!("sandbox create task failed: {e}")))??;
                    if cancel.is_cancelled() {
                        let _ = cleanup_provider.destroy(&handle).await;
                        return Err(SwarmError::Cancelled);
                    }
                    handle
                }
                () = cancel.cancelled() => {
                    tokio::spawn(async move {
                        if let Ok(Ok(handle)) = create_task.await {
                            let _ = cleanup_provider.destroy(&handle).await;
                        }
                    });
                    return Err(SwarmError::Cancelled);
                }
                () = tokio::time::sleep_until(deadline) => {
                    tokio::spawn(async move {
                        if let Ok(Ok(handle)) = create_task.await {
                            let _ = cleanup_provider.destroy(&handle).await;
                        }
                    });
                    return Err(SwarmError::Timeout(timeout_ms));
                }
            }
        } else {
            provider.create(&spec).await?
        };
        let mut active_sessions = BTreeSet::new();
        if shared {
            if let Some(sid) = initial_shared_session {
                active_sessions.insert(sid.clone());
            }
        }
        let record = SlotRecord {
            id: slot_id.clone(),
            harness: harness.clone(),
            tier: handle.tier,
            provider,
            handle,
            state,
            session: None,
            tasks_served: 0,
            dedicated,
            tenant_id,
            shared,
            active_sessions,
            dirty: false,
            last_used_ms: now_ms(),
            workspace: workspace.clone(),
        };
        self.state.lock().pool.insert(record);
        Ok(slot_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn obtain_shared_slot(
        &self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        req: &TaskRequest,
        workspace: &WorkspaceKey,
        session_id: &SessionId,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<SlotId> {
        let provider = self.provider_for(min_tier, req.multi_tenant)?;
        let required = self.cfg.tier_policy.required(min_tier, req.multi_tenant);
        let max_per_slot = self.cfg.max_sessions_per_shared_sandbox.max(1);
        let max_slots = self.cfg.max_slots_for(harness);
        let tenant = req.tenant_id.clone();
        let key: SharedCreateKey = (harness.clone(), provider.tier(), tenant.clone(), workspace.clone());
        let wait_deadline = deadline.min(Instant::now() + Duration::from_millis(self.cfg.slot_wait_timeout_ms));
        loop {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            let notified = self.slot_freed.notified();
            let action = {
                let mut st = self.state.lock();
                if let Some(slot_id) =
                    st.pool.pick_for_shared(harness, required, tenant.as_deref(), workspace, max_per_slot, session_id)
                {
                    Ok(Some(slot_id))
                } else if st.pending_shared_creates.get(&key).copied().unwrap_or(0) > 0 {
                    // Another concurrent shared_sandbox task is already booting a
                    // warm sandbox for this exact (harness, tier, tenant, workspace):
                    // wait and share it once ready.
                    Ok(None)
                } else {
                    let pending = st.pending_creates.get(harness).copied().unwrap_or(0);
                    if st.pool.count_pooled(harness) + pending < max_slots {
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        *st.pending_shared_creates.entry(key.clone()).or_insert(0) += 1;
                        Err(())
                    } else {
                        Ok(None)
                    }
                }
            };
            match action {
                Ok(Some(slot_id)) => return Ok(slot_id),
                Ok(None) => {
                    if Instant::now() >= wait_deadline {
                        return Err(SwarmError::NoCapacity(format!("no free shared slot for harness `{harness}`")));
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(SwarmError::Cancelled),
                        _ = tokio::time::timeout_at(wait_deadline, notified) => {}
                    }
                }
                Err(()) => {
                    let created = self
                        .create_slot(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            true,
                            Some(session_id),
                            SlotState::Idle,
                        )
                        .await;
                    {
                        let mut st = self.state.lock();
                        if let Some(n) = st.pending_creates.get_mut(harness) {
                            *n = n.saturating_sub(1);
                        }
                        if let Some(n) = st.pending_shared_creates.get_mut(&key) {
                            *n = n.saturating_sub(1);
                            if *n == 0 {
                                st.pending_shared_creates.remove(&key);
                            }
                        }
                    }
                    self.slot_freed.notify_waiters();
                    return created;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn obtain_slot(
        &self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        req: &TaskRequest,
        dedicated: bool,
        reuse_warm: bool,
        workspace: &WorkspaceKey,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<SlotId> {
        let provider = self.provider_for(min_tier, req.multi_tenant)?;
        let required = self.cfg.tier_policy.required(min_tier, req.multi_tenant);
        if dedicated {
            return self
                .create_slot_inner(
                    harness,
                    provider,
                    Some(req),
                    workspace,
                    true,
                    false,
                    None,
                    SlotState::Busy,
                    Some((cancel, deadline, timeout_ms)),
                )
                .await;
        }
        let max_slots = self.cfg.max_slots_for(harness);
        let wait_deadline = deadline.min(Instant::now() + Duration::from_millis(self.cfg.slot_wait_timeout_ms));
        loop {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            let notified = self.slot_freed.notified();
            let plan = {
                let mut st = self.state.lock();
                let picked = if reuse_warm {
                    st.pool.pick_for_fresh(harness, required, workspace, &req.prompt, &self.kv)
                } else {
                    None
                };
                if let Some(pick) = picked {
                    SlotPlan::Picked(pick)
                } else {
                    let pending = st.pending_creates.get(harness).copied().unwrap_or(0);
                    if st.pool.count_pooled(harness) + pending < max_slots {
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        SlotPlan::Create
                    } else if !reuse_warm {
                        match st.pool.lru_idle(harness) {
                            Some(victim) => {
                                if let Some(s) = st.pool.get_mut(&victim) {
                                    s.state = SlotState::Draining;
                                }
                                *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                                SlotPlan::EvictThenCreate(victim)
                            }
                            None => SlotPlan::Wait,
                        }
                    } else {
                        SlotPlan::Wait
                    }
                }
            };
            match plan {
                SlotPlan::Picked(pick) => {
                    if let Some(old) = &pick.evict {
                        self.evict_session_keep_slot(old).await;
                    }
                    if pick.needs_reset {
                        let target = {
                            let st = self.state.lock();
                            st.pool.get(&pick.slot_id).map(|s| (Arc::clone(&s.provider), s.handle.clone()))
                        };
                        if let Some((p, h)) = target {
                            if let Err(e) = p.reset_slot(&h).await {
                                self.retire_slot(&pick.slot_id, true).await;
                                return Err(e);
                            }
                        }
                        if let Some(s) = self.state.lock().pool.get_mut(&pick.slot_id) {
                            s.dirty = false;
                        }
                    }
                    if cancel.is_cancelled() {
                        self.release_slot(&pick.slot_id, None);
                        return Err(SwarmError::Cancelled);
                    }
                    return Ok(pick.slot_id);
                }
                SlotPlan::Create | SlotPlan::EvictThenCreate(_) => {
                    struct PendingCreateGuard<'a> {
                        state: &'a Mutex<State>,
                        slot_freed: &'a Notify,
                        harness: HarnessKind,
                    }
                    impl Drop for PendingCreateGuard<'_> {
                        fn drop(&mut self) {
                            let mut st = self.state.lock();
                            if let Some(n) = st.pending_creates.get_mut(&self.harness) {
                                *n = n.saturating_sub(1);
                                if *n == 0 {
                                    st.pending_creates.remove(&self.harness);
                                }
                            }
                            drop(st);
                            self.slot_freed.notify_waiters();
                        }
                    }
                    let _pending_guard = PendingCreateGuard {
                        state: &self.state,
                        slot_freed: &self.slot_freed,
                        harness: harness.clone(),
                    };
                    if let SlotPlan::EvictThenCreate(victim) = &plan {
                        self.retire_slot(victim, true).await;
                    }
                    return self
                        .create_slot_inner(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            false,
                            None,
                            SlotState::Busy,
                            Some((cancel, deadline, timeout_ms)),
                        )
                        .await;
                }
                SlotPlan::Wait => {
                    if Instant::now() >= wait_deadline {
                        return Err(SwarmError::NoCapacity(format!("no free slot for harness `{harness}`")));
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(SwarmError::Cancelled),
                        _ = tokio::time::timeout_at(wait_deadline, notified) => {}
                    }
                }
            }
        }
    }

    /// Mark a turn finished on `session_id` and release the slot if non-shared.
    fn finish_session_turn(&self, slot_id: &SlotId, session_id: &SessionId, shared_session: bool) {
        if let Some(entry) = self.state.lock().sessions.get_mut(session_id) {
            entry.busy = false;
        }
        if !shared_session {
            self.release_slot(slot_id, Some(session_id));
        } else {
            self.slot_freed.notify_waiters();
        }
    }

    /// Mark a slot idle again (keeping `session` bound) and wake waiters.
    fn release_slot(&self, slot_id: &SlotId, session: Option<&SessionId>) {
        {
            let mut st = self.state.lock();
            if let Some(sid) = session {
                if let Some(entry) = st.sessions.get_mut(sid) {
                    entry.busy = false;
                }
            }
            let alive = session.is_some_and(|s| st.sessions.contains_key(s));
            if let Some(slot) = st.pool.get_mut(slot_id) {
                if slot.state == SlotState::Busy {
                    slot.state = SlotState::Idle;
                }
                if alive {
                    slot.session = session.cloned();
                }
                slot.last_used_ms = now_ms();
            }
        }
        self.slot_freed.notify_waiters();
    }

    /// Destroy (or for pooled slots with `destroy == false`, just free) a slot.
    async fn retire_slot(&self, slot_id: &SlotId, destroy: bool) {
        let removed = {
            let mut st = self.state.lock();
            if destroy {
                st.pool.remove(slot_id)
            } else {
                if let Some(s) = st.pool.get_mut(slot_id) {
                    s.state = SlotState::Idle;
                    s.session = None;
                }
                None
            }
        };
        if let Some(slot) = removed {
            if let Err(e) = slot.provider.destroy(&slot.handle).await {
                tracing::warn!(slot = %slot.id, error = %e, "failed to destroy sandbox");
            }
        }
        self.slot_freed.notify_waiters();
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_session(
        &self,
        driver: &Arc<dyn AgentHarnessDriver>,
        slot_id: &SlotId,
        session_id: &SessionId,
        req: &TaskRequest,
        lease: Option<&SlotLease>,
        import: Option<&SessionCapsule>,
        handle_override: Option<&SandboxHandle>,
    ) -> Result<(Arc<SessionSupervisor>, Option<LossReport>)> {
        let (provider, handle) = {
            let st = self.state.lock();
            let slot = st.pool.get(slot_id).ok_or_else(|| SwarmError::Sandbox(format!("slot `{slot_id}` vanished")))?;
            (Arc::clone(&slot.provider), handle_override.cloned().unwrap_or_else(|| slot.handle.clone()))
        };
        let redactor = self.redactor_for(Some(req));
        let wrapper = Arc::new(SandboxProcessWrapper::new(provider, handle.clone()));
        let mut ctx = SessionContext::new(session_id.clone(), handle.workdir.clone())
            .with_wrapper(wrapper)
            .with_redactor(redactor.clone());
        ctx.env = req.env.clone();
        if let Some(lease) = lease {
            for (k, v) in &lease.env {
                if let Some(surrogate) = self.surrogates.get(&(lease.slot_id.clone(), k.clone())) {
                    ctx.env.insert(k.clone(), surrogate.clone());
                } else {
                    ctx.env.insert(k.clone(), v.clone());
                }
            }
            ctx.env.insert("SWARM_AUTH_SLOT".into(), lease.slot_id.clone());
        }
        ctx.model = req.model.clone();
        match import {
            Some(capsule) => {
                let imported = driver.import_capsule(ctx, capsule).await.map_err(|e| scrub_error(&redactor, e))?;
                let sup = SessionSupervisor::new(imported.session, self.cfg.replay_capacity).with_redactor(redactor);
                sup.seed_transcript(capsule.turns.clone());
                if let Some(pre) = imported.preamble {
                    sup.set_preamble(pre);
                }
                Ok((Arc::new(sup), Some(imported.report)))
            }
            None => {
                let session = driver.start_session(ctx).await.map_err(|e| scrub_error(&redactor, e))?;
                Ok((Arc::new(SessionSupervisor::new(session, self.cfg.replay_capacity).with_redactor(redactor)), None))
            }
        }
    }

    // -------------------------------------------------------------- sessions

    async fn store_capsule(&self, sup: &SessionSupervisor, fence: FenceToken) {
        if let Ok(capsule) = sup.export_capsule(fence).await {
            let capsule = scrub_capsule(&self.redactor_for(None), capsule);
            let mut st = self.state.lock();
            let sid = capsule.session_id.clone();
            if st.capsules.insert(sid.clone(), capsule).is_none() {
                st.capsule_order.push_back(sid);
            }
            while st.capsule_order.len() > self.cfg.capsule_retention {
                if let Some(old) = st.capsule_order.pop_front() {
                    st.capsules.remove(&old);
                }
            }
        }
    }

    /// Remove a session: export its capsule, close the agent, clean up any
    /// per-session shared-sandbox dirs, and free (pooled) or destroy (dedicated) its slot.
    async fn discard_session(&self, session_id: &SessionId) {
        let entry = self.state.lock().sessions.remove(session_id);
        let Some(entry) = entry else { return };
        self.store_capsule(&entry.supervisor, entry.fence).await;
        if let Err(e) = entry.supervisor.close().await {
            tracing::warn!(session = %session_id, error = %e, "session close failed");
        }
        let (dedicated, shared_cleanup) = {
            let mut st = self.state.lock();
            match st.pool.get_mut(&entry.slot_id) {
                Some(slot) => {
                    if slot.session.as_ref() == Some(session_id) {
                        slot.session = None;
                    }
                    let cleanup = if entry.shared_session {
                        slot.active_sessions.remove(session_id);
                        Some((Arc::clone(&slot.provider), slot.handle.clone()))
                    } else {
                        None
                    };
                    (slot.dedicated, cleanup)
                }
                None => (false, None),
            }
        };
        if let Some((provider, base_handle)) = shared_cleanup {
            if let Err(e) = provider.cleanup_session(&base_handle, session_id.as_str()).await {
                tracing::warn!(session = %session_id, error = %e, "shared session cleanup failed");
            }
        }
        if dedicated {
            self.retire_slot(&entry.slot_id, true).await;
        } else {
            self.slot_freed.notify_waiters();
        }
    }

    /// Evict a session from a pooled slot that has just been claimed for reuse.
    async fn evict_session_keep_slot(&self, session_id: &SessionId) {
        let entry = self.state.lock().sessions.remove(session_id);
        if let Some(entry) = entry {
            self.store_capsule(&entry.supervisor, entry.fence).await;
            let _ = entry.supervisor.close().await;
        }
    }

    /// Export a portable capsule for a live or recently closed session.
    pub async fn export_capsule(&self, session_id: &SessionId) -> Result<SessionCapsule> {
        let redactor = self.redactor_for(None);
        let live = {
            let st = self.state.lock();
            st.sessions.get(session_id).map(|e| (Arc::clone(&e.supervisor), e.fence))
        };
        if let Some((sup, fence)) = live {
            return sup.export_capsule(fence).await.map(|c| scrub_capsule(&redactor, c));
        }
        self.state
            .lock()
            .capsules
            .get(session_id)
            .cloned()
            .map(|c| scrub_capsule(&redactor, c))
            .ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))
    }

    /// Close a live session (its capsule stays available for import).
    pub async fn close_session(&self, session_id: &SessionId) -> Result<bool> {
        let busy = {
            let st = self.state.lock();
            match st.sessions.get(session_id) {
                None => return Ok(false),
                Some(e) => {
                    e.busy || (!e.shared_session && st.pool.get(&e.slot_id).is_some_and(|s| s.state == SlotState::Busy))
                }
            }
        };
        if busy {
            return Err(SwarmError::SessionBusy(session_id.clone()));
        }
        self.discard_session(session_id).await;
        Ok(true)
    }

    /// Current fence of a live session.
    pub fn session_fence(&self, session_id: &SessionId) -> Option<FenceToken> {
        self.state.lock().sessions.get(session_id).map(|e| e.fence)
    }

    // ---------------------------------------------------------------- status

    /// Pool status.
    pub fn pool_status(&self) -> PoolStatus {
        let st = self.state.lock();
        PoolStatus { slots: st.pool.snapshot(), queue_depth: self.queue.len(), live_sessions: st.sessions.len() }
    }

    /// Quota status.
    pub fn quota_status(&self) -> QuotaStatusView {
        QuotaStatusView { auth_slots: self.auth_pool.status(now_ms()), ledger: self.ledger.snapshot() }
    }

    /// Prometheus text exposition.
    pub fn render_metrics(&self) -> String {
        let pool = self.pool_status();
        #[allow(clippy::cast_precision_loss)]
        {
            self.metrics.set_gauge("agent_swarm_queue_depth", &[], pool.queue_depth as f64);
            self.metrics.set_gauge("agent_swarm_live_sessions", &[], pool.live_sessions as f64);
            for state in ["idle", "busy", "draining"] {
                let n = pool
                    .slots
                    .iter()
                    .filter(|s| {
                        matches!(
                            (state, s.state),
                            ("idle", SlotState::Idle) | ("busy", SlotState::Busy) | ("draining", SlotState::Draining)
                        )
                    })
                    .count();
                self.metrics.set_gauge("agent_swarm_slots", &[("state", state)], n as f64);
            }
        }
        let quota = self.quota_status();
        render_prometheus(&self.metrics, &quota.auth_slots, &quota.ledger)
    }

    // ----------------------------------------------------------- maintenance

    /// Pre-create warm slots up to each spec's `min_warm`.
    pub async fn warm_up(&self) -> Result<usize> {
        let mut created = 0;
        for spec in self.cfg.warm_pools.clone() {
            let provider = self.provider_for(spec.tier, false)?;
            loop {
                let need = {
                    let st = self.state.lock();
                    let have = st.pool.count_pooled(&spec.harness);
                    have < spec.min_warm && have < self.cfg.max_slots_for(&spec.harness)
                };
                if !need {
                    break;
                }
                let ws: WorkspaceKey = (WorkspaceIsolation::CleanScratch, None);
                self.create_slot(&spec.harness, Arc::clone(&provider), None, &ws, false, false, None, SlotState::Idle)
                    .await?;
                created += 1;
            }
        }
        if created > 0 {
            self.slot_freed.notify_waiters();
        }
        Ok(created)
    }

    /// One maintenance pass: reap dead sessions, evict idle sessions past TTL,
    /// health-probe clean idle slots, re-warm, and reap provider orphans.
    pub async fn run_maintenance(&self) -> Result<MaintenanceReport> {
        let mut report = MaintenanceReport::default();
        let now = now_ms();
        let (dead, idle): (Vec<SessionId>, Vec<SessionId>) = {
            let st = self.state.lock();
            let mut dead = Vec::new();
            let mut idle = Vec::new();
            for (sid, e) in &st.sessions {
                let busy = e.busy
                    || (!e.shared_session && st.pool.get(&e.slot_id).is_some_and(|s| s.state == SlotState::Busy));
                if busy {
                    continue;
                }
                if !e.supervisor.is_alive() {
                    dead.push(sid.clone());
                } else if now.saturating_sub(e.last_used_ms) > self.cfg.session_idle_ttl_ms {
                    idle.push(sid.clone());
                }
            }
            (dead, idle)
        };
        for sid in &dead {
            self.discard_session(sid).await;
        }
        for sid in &idle {
            self.discard_session(sid).await;
        }
        report.dead_sessions = dead.len();
        report.idle_evicted = idle.len();

        let probes: Vec<(SlotId, Arc<dyn SandboxProvider>, agent_swarm_core::SandboxHandle)> = {
            let mut st = self.state.lock();
            let ids = st.pool.ids();
            let mut out = Vec::new();
            for id in ids {
                if let Some(s) = st.pool.get_mut(&id) {
                    if s.state == SlotState::Idle && s.session.is_none() && s.active_sessions.is_empty() {
                        s.state = SlotState::Draining;
                        out.push((id, Arc::clone(&s.provider), s.handle.clone()));
                    }
                }
            }
            out
        };
        for (id, provider, handle) in probes {
            let ok = provider
                .exec(&handle, ProcessSpec::new("true"), Duration::from_secs(10))
                .await
                .is_ok_and(|o| o.exit_code == 0);
            if ok {
                if let Some(s) = self.state.lock().pool.get_mut(&id) {
                    s.state = SlotState::Idle;
                }
            } else {
                self.retire_slot(&id, true).await;
                report.unhealthy_slots += 1;
            }
        }
        self.slot_freed.notify_waiters();
        report.warmed = self.warm_up().await?;
        for p in &self.providers {
            report.orphans_reaped += p.reap_orphans().await.unwrap_or(0);
        }
        Ok(report)
    }

    /// Graceful drain: stop accepting work, cancel queued tasks, wait for
    /// running tasks (up to `grace`), then close every session and destroy
    /// every sandbox.
    pub async fn shutdown(&self, grace: Duration) {
        self.queue.close();
        while let Some(q) = self.queue.try_pop() {
            q.record.finish(Err(SwarmError::Cancelled));
        }
        let deadline = Instant::now() + grace;
        while {
            let st = self.state.lock();
            st.pool.busy_count() > 0 || st.sessions.values().any(|e| e.busy)
        } && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let records: Vec<Arc<TaskRecord>> = self.tasks.lock().map.values().cloned().collect();
        for r in records {
            r.cancel.cancel();
        }
        let sessions: Vec<SessionId> = self.state.lock().sessions.keys().cloned().collect();
        for sid in sessions {
            self.discard_session(&sid).await;
        }
        let slots = self.state.lock().pool.ids();
        for id in slots {
            self.retire_slot(&id, true).await;
        }
        let sentinel = self.sentinel.lock().take();
        if let Some(sentinel) = sentinel {
            sentinel.shutdown().await;
        }
    }
}

/// Normalize a [`SlotId`] (e.g. `slot_<hex>`) into a DNS-1123-safe sandbox id
/// (`slot-<hex>`, `<= 55` bytes so providers can append suffixes like `-egress`
/// within Kubernetes's 63-byte DNS-1123 label limit).
fn dns_safe_sandbox_id(slot_id: &SlotId) -> String {
    let mut out = String::with_capacity(slot_id.as_str().len());
    for b in slot_id.as_str().bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' {
            out.push(b as char);
        } else if b.is_ascii_uppercase() {
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let mut s = if trimmed.is_empty() { "sbx-0".to_owned() } else { trimmed.to_owned() };
    s.truncate(55);
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() { "sbx-0".to_owned() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_quota::AuthSlot;
    use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};

    #[tokio::test]
    async fn redactor_cache_reuses_base_and_invalidates_on_auth_pool_update() {
        let dir = tempfile::tempdir().unwrap();
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let pool = Arc::new(AuthPool::new(
            PoolStrategy::default(),
            vec![
                AuthSlot::new("s1", "codex", "a@example.test", PayerMode::NativeSubscription)
                    .with_env("API_KEY", "canary-initial-pool-secret-1111"),
            ],
        ));
        let orch = SwarmOrchestrator::builder().provider(provider).auth_pool(Arc::clone(&pool)).build().unwrap();

        let v_initial = pool.secret_version();
        let req_plain = TaskRequest::new(HarnessKind::Codex, "hello");
        let r1 = orch.redactor_for(Some(&req_plain));
        assert!(r1.contains_leak("canary-initial-pool-secret-1111"));
        assert_eq!(orch.base_redactor.lock().0, v_initial);

        // Request with its own env secret extends base without poisoning base cache.
        let mut req_extra = TaskRequest::new(HarnessKind::Codex, "hello");
        req_extra.env.insert("REQ_TOKEN".into(), "canary-per-request-secret-2222".into());
        let r_extra = orch.redactor_for(Some(&req_extra));
        assert!(r_extra.contains_leak("canary-initial-pool-secret-1111"));
        assert!(r_extra.contains_leak("canary-per-request-secret-2222"));
        assert!(!orch.redactor_for(None).contains_leak("canary-per-request-secret-2222"));

        // Dynamic auth_pool update bumps secret_version and refreshes cached base redactor.
        pool.add_slot(
            AuthSlot::new("s2", "codex", "b@example.test", PayerMode::NativeSubscription)
                .with_env("API_KEY", "canary-rotated-pool-secret-3333"),
        );
        let r_updated = orch.redactor_for(Some(&req_plain));
        assert!(r_updated.contains_leak("canary-initial-pool-secret-1111"));
        assert!(r_updated.contains_leak("canary-rotated-pool-secret-3333"));
        assert_eq!(orch.base_redactor.lock().0, pool.secret_version());

        orch.shutdown(Duration::from_secs(1)).await;
    }

    #[test]
    fn dns_safe_sandbox_id_produces_valid_dns_1123_label() {
        let id = dns_safe_sandbox_id(&SlotId::random());
        assert!(id.starts_with("slot-"));
        assert!(id.len() <= 55);
        assert!(id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert!(!id.starts_with('-') && !id.ends_with('-'));
        assert_eq!(dns_safe_sandbox_id(&SlotId::from("Slot_ABC_123")), "slot-abc-123");
    }
}
