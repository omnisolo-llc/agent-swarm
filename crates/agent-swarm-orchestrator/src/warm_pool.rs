//! Warm pool bookkeeping (synchronous state; all I/O happens in the orchestrator).

use agent_swarm_core::{HarnessKind, SandboxHandle, SandboxTier, SessionId, SlotId, WorkspaceIsolation};
use agent_swarm_quota::KvPrefixRouter;
use agent_swarm_sandbox::SandboxProvider;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

/// Slot lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotState {
    /// Free (possibly still hosting an idle, reusable session).
    Idle,
    /// Executing a task.
    Busy,
    /// Being drained / destroyed.
    Draining,
}

/// Workspace provisioning key; slots are only reused for matching keys.
pub type WorkspaceKey = (WorkspaceIsolation, Option<PathBuf>);

/// One sandbox slot.
#[derive(Debug, Clone)]
pub struct SlotRecord {
    /// Slot id.
    pub id: SlotId,
    /// Harness the slot serves.
    pub harness: HarnessKind,
    /// Tier delivered by the provider.
    pub tier: SandboxTier,
    /// Provider that owns the sandbox.
    pub provider: Arc<dyn SandboxProvider>,
    /// Sandbox handle.
    pub handle: SandboxHandle,
    /// State.
    pub state: SlotState,
    /// Session currently bound to the slot.
    pub session: Option<SessionId>,
    /// Tasks served so far.
    pub tasks_served: u64,
    /// Dedicated (`FreshSandbox` / `PerSessionMicroVm`) slot — never pooled.
    pub dedicated: bool,
    /// Owning tenant (never shared across distinct tenants when multi_tenant or shared).
    pub tenant_id: Option<String>,
    /// Whether this slot serves a multi-tenant workload (never reused across tenants).
    pub multi_tenant: bool,
    /// Multi-session shared warm sandbox (`IsolationMode::SharedSandbox`).
    pub shared: bool,
    /// Concurrent sessions currently hosted inside this shared sandbox.
    pub active_sessions: BTreeSet<SessionId>,
    /// Hosted a session since its last reset.
    pub dirty: bool,
    /// Last use (ms since epoch).
    pub last_used_ms: u64,
    /// Workspace key the sandbox was provisioned with.
    pub workspace: WorkspaceKey,
}

/// Serializable slot view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSnapshot {
    /// Slot id.
    pub slot_id: SlotId,
    /// Harness.
    pub harness: HarnessKind,
    /// Tier.
    pub tier: SandboxTier,
    /// State.
    pub state: SlotState,
    /// Bound session.
    pub session_id: Option<SessionId>,
    /// Tasks served.
    pub tasks_served: u64,
    /// Dedicated slot.
    pub dedicated: bool,
}

/// Outcome of selecting a slot for a fresh session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    /// Chosen slot (already marked busy).
    pub slot_id: SlotId,
    /// Session that must be evicted first.
    pub evict: Option<SessionId>,
    /// Slot must be reset before use.
    pub needs_reset: bool,
}

/// Warm pool state.
#[derive(Debug, Default)]
pub struct WarmPoolManager {
    slots: BTreeMap<SlotId, SlotRecord>,
}

impl WarmPoolManager {
    /// Empty pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a slot.
    pub fn insert(&mut self, slot: SlotRecord) {
        self.slots.insert(slot.id.clone(), slot);
    }

    /// Remove a slot.
    pub fn remove(&mut self, id: &SlotId) -> Option<SlotRecord> {
        self.slots.remove(id)
    }

    /// Borrow a slot.
    pub fn get(&self, id: &SlotId) -> Option<&SlotRecord> {
        self.slots.get(id)
    }

    /// Mutably borrow a slot.
    pub fn get_mut(&mut self, id: &SlotId) -> Option<&mut SlotRecord> {
        self.slots.get_mut(id)
    }

    /// All slot ids.
    pub fn ids(&self) -> Vec<SlotId> {
        self.slots.keys().cloned().collect()
    }

    /// Non-dedicated slots serving `harness`.
    pub fn count_pooled(&self, harness: &HarnessKind) -> usize {
        self.slots.values().filter(|s| !s.dedicated && &s.harness == harness).count()
    }

    /// Dedicated slots (`FreshSandbox` / `PerSessionMicroVm`) currently in the pool.
    pub fn count_dedicated(&self) -> usize {
        self.slots.values().filter(|s| s.dedicated).count()
    }

    /// Select the least-recently-used evictable dedicated slot.
    pub fn lru_evictable_dedicated(&self, is_idle: impl Fn(&SessionId, bool) -> bool) -> Option<SlotId> {
        self.slots
            .values()
            .filter(|s| {
                s.dedicated
                    && s.state == SlotState::Idle
                    && if s.shared {
                        s.active_sessions.iter().all(|sid| is_idle(sid, true))
                    } else {
                        s.session.as_ref().is_none_or(|sid| is_idle(sid, false))
                    }
            })
            .min_by_key(|s| s.last_used_ms)
            .map(|s| s.id.clone())
    }

    /// Busy slots.
    pub fn busy_count(&self) -> usize {
        self.slots.values().filter(|s| s.state == SlotState::Busy).count()
    }

    /// Select an existing shared warm slot (`IsolationMode::SharedSandbox`)
    /// matching `(harness, min_tier, tenant_id, workspace)` with room for
    /// another concurrent isolated session, preferring lowest matching tier and
    /// highest allocation (`MostAllocated` bin-packing), and atomically reserve
    /// `session_id` inside `active_sessions`.
    #[allow(clippy::too_many_arguments)]
    pub fn pick_for_shared(
        &mut self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        tenant_id: Option<&str>,
        multi_tenant: bool,
        workspace: &WorkspaceKey,
        max_sessions: usize,
        session_id: &SessionId,
    ) -> Option<SlotId> {
        if multi_tenant && tenant_id.is_none() {
            return None;
        }
        let cap = max_sessions.max(1);
        let chosen = self
            .slots
            .values()
            .filter(|s| {
                s.shared
                    && !s.dedicated
                    && s.state != SlotState::Draining
                    && &s.harness == harness
                    && s.tier >= min_tier
                    && s.multi_tenant == multi_tenant
                    && s.tenant_id.as_deref() == tenant_id
                    && &s.workspace == workspace
                    && s.active_sessions.len() < cap
            })
            .max_by(|a, b| {
                a.tier
                    .cmp(&b.tier)
                    .reverse()
                    .then_with(|| a.active_sessions.len().cmp(&b.active_sessions.len()))
                    .then_with(|| a.tasks_served.cmp(&b.tasks_served))
                    .then_with(|| a.id.as_str().cmp(b.id.as_str()).reverse())
            })
            .map(|s| s.id.clone())?;
        if let Some(slot) = self.slots.get_mut(&chosen) {
            slot.active_sessions.insert(session_id.clone());
        }
        Some(chosen)
    }

    /// Select (and mark busy) the best idle pooled slot for a fresh session.
    ///
    /// Order: lowest matching tier first, then clean idle slots (KV-prefix
    /// affinity), otherwise the least-recently-used idle slot whose session
    /// gets evicted. When `multi_tenant` is set, only slots already bound to the
    /// exact `tenant_id` (or never-used pre-warmed slots, which are then stamped
    /// to `tenant_id`) are eligible.
    #[allow(clippy::too_many_arguments)]
    pub fn pick_for_fresh(
        &mut self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        tenant_id: Option<&str>,
        multi_tenant: bool,
        workspace: &WorkspaceKey,
        prompt: &str,
        kv: &KvPrefixRouter,
    ) -> Option<Pick> {
        if multi_tenant && tenant_id.is_none() {
            return None;
        }
        let eligible = |s: &&SlotRecord| {
            let tenant_ok = if multi_tenant {
                (s.multi_tenant && s.tenant_id.as_deref() == tenant_id)
                    || (!s.dirty && s.tasks_served == 0 && s.tenant_id.is_none() && !s.multi_tenant)
            } else {
                !s.multi_tenant && (s.tenant_id.is_none() || tenant_id.is_none() || s.tenant_id.as_deref() == tenant_id)
            };
            !s.dedicated
                && !s.shared
                && s.state == SlotState::Idle
                && &s.harness == harness
                && s.tier >= min_tier
                && tenant_ok
                && &s.workspace == workspace
        };
        let min_clean_tier = self.slots.values().filter(eligible).filter(|s| s.session.is_none()).map(|s| s.tier).min();
        let chosen = if let Some(target_tier) = min_clean_tier {
            let clean: Vec<String> = self
                .slots
                .values()
                .filter(eligible)
                .filter(|s| s.session.is_none() && s.tier == target_tier)
                .map(|s| s.id.to_string())
                .collect();
            kv.pick(prompt, &clean).map(|id| SlotId::new(id.as_str()))
        } else {
            self.slots.values().filter(eligible).min_by_key(|s| (s.tier, s.last_used_ms)).map(|s| s.id.clone())
        }?;
        let slot = self.slots.get_mut(&chosen)?;
        slot.state = SlotState::Busy;
        if multi_tenant {
            slot.multi_tenant = true;
            slot.tenant_id = tenant_id.map(str::to_owned);
        }
        let evict = slot.session.take();
        Some(Pick { slot_id: chosen, needs_reset: slot.dirty || evict.is_some(), evict })
    }

    /// Select a matching shared warm slot that has at least one evictable idle
    /// session, returning `(slot_id, victim_session_id)` for the globally least-
    /// recently-used idle session (`idle_session_last_used` returns `Some(ts)`
    /// for evictable idle sessions — callers may return `Some(0)` for dead
    /// sessions so they are evicted first — and `None` for busy/reserved ones).
    pub fn pick_shared_for_session_eviction(
        &self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        tenant_id: Option<&str>,
        multi_tenant: bool,
        workspace: &WorkspaceKey,
        idle_session_last_used: impl Fn(&SessionId) -> Option<u64>,
    ) -> Option<(SlotId, SessionId)> {
        if multi_tenant && tenant_id.is_none() {
            return None;
        }
        self.slots
            .values()
            .filter(|s| {
                s.shared
                    && !s.dedicated
                    && s.state != SlotState::Draining
                    && &s.harness == harness
                    && s.tier >= min_tier
                    && s.multi_tenant == multi_tenant
                    && s.tenant_id.as_deref() == tenant_id
                    && &s.workspace == workspace
            })
            .filter_map(|s| {
                let (victim_sid, ts) = s
                    .active_sessions
                    .iter()
                    .filter_map(|sid| idle_session_last_used(sid).map(|ts| (sid, ts)))
                    .min_by_key(|(_, ts)| *ts)?;
                Some((s.id.clone(), victim_sid.clone(), ts))
            })
            .min_by_key(|(_, _, ts)| *ts)
            .map(|(slot_id, victim_sid, _)| (slot_id, victim_sid))
    }

    /// Least-recently-used idle pooled slot for `harness` (eviction candidate).
    ///
    /// Includes both idle exclusive slots and idle empty shared slots,
    /// preferring empty slots before occupied ones.
    pub fn lru_idle(&self, harness: &HarnessKind) -> Option<SlotId> {
        self.slots
            .values()
            .filter(|s| {
                !s.dedicated
                    && s.state == SlotState::Idle
                    && &s.harness == harness
                    && (!s.shared || s.active_sessions.is_empty())
            })
            .min_by_key(|s| (u8::from(s.session.is_some()), s.last_used_ms))
            .map(|s| s.id.clone())
    }

    /// Least-recently-used evictable idle pooled slot for `harness`.
    ///
    /// Considers both non-shared `Idle` slots (whose bound session, if any, is
    /// idle) and `shared` `Idle` slots whose `active_sessions` are all idle (or
    /// empty). Completely empty slots are evicted before occupied idle slots.
    /// `session_is_idle(session_id, is_shared)` reports whether `session_id` is
    /// safe to evict (for shared slots, reserved-but-unstarted sessions absent
    /// from the session table must return `false`).
    pub fn lru_evictable_idle(
        &self,
        harness: &HarnessKind,
        session_is_idle: impl Fn(&SessionId, bool) -> bool,
    ) -> Option<SlotId> {
        self.slots
            .values()
            .filter(|s| {
                !s.dedicated
                    && s.state == SlotState::Idle
                    && &s.harness == harness
                    && if s.shared {
                        s.active_sessions.iter().all(|sid| session_is_idle(sid, true))
                    } else {
                        s.session.as_ref().is_none_or(|sid| session_is_idle(sid, false))
                    }
            })
            .min_by_key(|s| {
                let occupied = if s.shared { s.active_sessions.len() } else { usize::from(s.session.is_some()) };
                (u8::from(occupied > 0), occupied, s.last_used_ms)
            })
            .map(|s| s.id.clone())
    }

    /// Iterate all slots mutably (used by maintenance sweeps).
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut SlotRecord> {
        self.slots.values_mut()
    }

    /// Snapshot for status APIs.
    pub fn snapshot(&self) -> Vec<SlotSnapshot> {
        self.slots
            .values()
            .map(|s| SlotSnapshot {
                slot_id: s.id.clone(),
                harness: s.harness.clone(),
                tier: s.tier,
                state: s.state,
                session_id: s.session.clone(),
                tasks_served: s.tasks_served,
                dedicated: s.dedicated,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};

    fn slot_record(
        id: &str,
        tier: SandboxTier,
        provider: Arc<dyn SandboxProvider>,
        root: &std::path::Path,
        shared: bool,
        active_sessions: usize,
        last_used_ms: u64,
    ) -> SlotRecord {
        let sessions = (0..active_sessions).map(|i| SessionId::new(format!("{id}-s{i}"))).collect();
        SlotRecord {
            id: SlotId::new(id),
            harness: HarnessKind::Custom("worker".into()),
            tier,
            provider,
            handle: agent_swarm_core::SandboxHandle {
                id: id.into(),
                tier,
                provider: "local".into(),
                root: root.to_path_buf(),
                home: root.to_path_buf(),
                tmp: root.to_path_buf(),
                workdir: root.to_path_buf(),
                env: BTreeMap::new(),
                native_id: None,
                created_at_ms: 1,
            },
            state: SlotState::Idle,
            session: None,
            tasks_served: active_sessions as u64,
            dedicated: false,
            tenant_id: Some("tenant-a".into()),
            multi_tenant: true,
            shared,
            active_sessions: sessions,
            dirty: false,
            last_used_ms,
            workspace: (WorkspaceIsolation::CleanScratch, None),
        }
    }

    #[test]
    fn pick_for_shared_prefers_lowest_matching_tier_and_most_allocated() {
        let dir = tempfile::tempdir().unwrap();
        let provider: Arc<dyn SandboxProvider> =
            Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path())).unwrap());
        let harness = HarnessKind::Custom("worker".into());
        let ws = (WorkspaceIsolation::CleanScratch, None);

        let mut pool = WarmPoolManager::new();
        // Empty Container slot vs 1-session Container slot vs MicroVm slot.
        pool.insert(slot_record("slot-vm", SandboxTier::MicroVm, Arc::clone(&provider), dir.path(), true, 3, 50));
        pool.insert(slot_record(
            "slot-c-empty",
            SandboxTier::Container,
            Arc::clone(&provider),
            dir.path(),
            true,
            0,
            10,
        ));
        pool.insert(slot_record(
            "slot-c-packed",
            SandboxTier::Container,
            Arc::clone(&provider),
            dir.path(),
            true,
            2,
            20,
        ));

        let picked = pool
            .pick_for_shared(&harness, SandboxTier::Container, Some("tenant-a"), true, &ws, 8, &SessionId::new("new-s"))
            .expect("shared slot picked");
        assert_eq!(
            picked,
            SlotId::new("slot-c-packed"),
            "MostAllocated + lowest matching tier must pick the packed Container slot over MicroVm or empty Container"
        );
        // Multi-tenant shared slot with None tenant_id is rejected.
        let mut anon = slot_record("slot-anon", SandboxTier::Container, Arc::clone(&provider), dir.path(), true, 0, 5);
        anon.tenant_id = None;
        pool.insert(anon);
        assert!(
            pool.pick_for_shared(&harness, SandboxTier::Container, None, true, &ws, 8, &SessionId::new("x")).is_none()
        );
    }

    #[test]
    fn pick_for_fresh_prefers_lowest_matching_tier_before_higher_tier() {
        let dir = tempfile::tempdir().unwrap();
        let provider: Arc<dyn SandboxProvider> =
            Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path())).unwrap());
        let harness = HarnessKind::Custom("worker".into());
        let ws = (WorkspaceIsolation::CleanScratch, None);
        let kv = KvPrefixRouter::new(256);

        let mut pool = WarmPoolManager::new();
        pool.insert(slot_record("slot-vm", SandboxTier::MicroVm, Arc::clone(&provider), dir.path(), false, 0, 10));
        pool.insert(slot_record("slot-c", SandboxTier::Container, Arc::clone(&provider), dir.path(), false, 0, 20));

        // Cross-tenant multi-tenant request must not reuse tenant-a's exclusive warm slot.
        assert!(
            pool.pick_for_fresh(&harness, SandboxTier::Container, Some("tenant-b"), true, &ws, "prompt", &kv).is_none()
        );
        let pick = pool
            .pick_for_fresh(&harness, SandboxTier::Container, Some("tenant-a"), true, &ws, "prompt", &kv)
            .expect("fresh slot picked");
        assert_eq!(pick.slot_id, SlotId::new("slot-c"), "lowest matching tier (Container) beats MicroVm");
    }
}
