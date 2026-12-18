//! Bounded priority queue with per-tenant WFQ/DRR fairness, wait-time aging,
//! and fast backpressure.

use agent_swarm_core::{Result, SwarmError, normalize_tenant_id};
use parking_lot::Mutex;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Minimum clamped queue priority (prevents defeating wait-time aging).
pub const MIN_QUEUE_PRIORITY: i32 = -100;
/// Maximum clamped queue priority (prevents defeating wait-time aging).
pub const MAX_QUEUE_PRIORITY: i32 = 100;
const DEFAULT_AGING_STEP: Duration = Duration::from_millis(200);

struct Entry<T> {
    priority: i32,
    seq: u64,
    enqueued_at: Instant,
    item: T,
}

impl<T> PartialEq for Entry<T> {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}
impl<T> Eq for Entry<T> {}
impl<T> PartialOrd for Entry<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<T> Ord for Entry<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher priority first; FIFO (lower seq first) within a priority.
        self.priority.cmp(&other.priority).then_with(|| other.seq.cmp(&self.seq))
    }
}

struct TenantBucket<T> {
    heap: BinaryHeap<Entry<T>>,
    virtual_start: u64,
    min_priority: i32,
    max_priority: i32,
    oldest_enqueued_at: Option<Instant>,
}

impl<T> TenantBucket<T> {
    fn new(virtual_start: u64, priority: i32) -> Self {
        Self {
            heap: BinaryHeap::new(),
            virtual_start,
            min_priority: priority,
            max_priority: priority,
            oldest_enqueued_at: None,
        }
    }

    fn push(&mut self, entry: Entry<T>) {
        self.min_priority = self.min_priority.min(entry.priority);
        self.max_priority = self.max_priority.max(entry.priority);
        self.oldest_enqueued_at =
            Some(self.oldest_enqueued_at.map_or(entry.enqueued_at, |cur| cur.min(entry.enqueued_at)));
        self.heap.push(entry);
    }

    fn pop_aged(&mut self, now: Instant, aging_step: Duration) -> Option<Entry<T>> {
        let can_age = self.oldest_enqueued_at.is_some_and(|t| now.saturating_duration_since(t) >= aging_step);
        if self.heap.len() <= 1 || self.min_priority == self.max_priority || !can_age {
            let popped = self.heap.pop();
            if self.heap.is_empty() {
                self.min_priority = i32::MAX;
                self.max_priority = i32::MIN;
                self.oldest_enqueued_at = None;
            }
            return popped;
        }
        // Mixed priorities present: apply wait-time aging so low-priority tasks never starve.
        let step_ms = aging_step.as_millis().max(1) as u64;
        let entries: Vec<Entry<T>> = std::mem::take(&mut self.heap).into_vec();
        let mut best_idx = 0usize;
        let mut best_key = (i64::MIN, std::cmp::Reverse(u64::MAX));
        for (idx, e) in entries.iter().enumerate() {
            let age_boost = (now.saturating_duration_since(e.enqueued_at).as_millis() as u64 / step_ms) as i64;
            let key = (i64::from(e.priority).saturating_add(age_boost), std::cmp::Reverse(e.seq));
            if idx == 0 || key > best_key {
                best_key = key;
                best_idx = idx;
            }
        }
        let mut chosen = None;
        let mut min_p = i32::MAX;
        let mut max_p = i32::MIN;
        let mut oldest: Option<Instant> = None;
        let mut rest = Vec::with_capacity(entries.len().saturating_sub(1));
        for (idx, e) in entries.into_iter().enumerate() {
            if idx == best_idx {
                chosen = Some(e);
            } else {
                min_p = min_p.min(e.priority);
                max_p = max_p.max(e.priority);
                oldest = Some(oldest.map_or(e.enqueued_at, |cur| cur.min(e.enqueued_at)));
                rest.push(e);
            }
        }
        self.min_priority = min_p;
        self.max_priority = max_p;
        self.oldest_enqueued_at = oldest;
        self.heap = BinaryHeap::from(rest);
        chosen
    }
}

struct Inner<T> {
    tenants: HashMap<Option<String>, TenantBucket<T>>,
    rr_order: VecDeque<Option<String>>,
    total_len: usize,
    virtual_clock: u64,
    next_seq: u64,
    closed: bool,
    aging_step: Duration,
}

/// Bounded fair-queuing priority queue with per-tenant WFQ/DRR scheduling,
/// wait-time aging, and backpressure (`QUEUE_FULL`).
pub struct PriorityQueue<T> {
    inner: Mutex<Inner<T>>,
    notify: Notify,
    capacity: usize,
    per_tenant_capacity: usize,
}

impl<T> std::fmt::Debug for PriorityQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PriorityQueue").field("len", &self.len()).field("capacity", &self.capacity).finish()
    }
}

impl<T> PriorityQueue<T> {
    /// Create a queue holding at most `capacity` items.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(Inner {
                tenants: HashMap::new(),
                rr_order: VecDeque::new(),
                total_len: 0,
                virtual_clock: 0,
                next_seq: 0,
                closed: false,
                aging_step: DEFAULT_AGING_STEP,
            }),
            notify: Notify::new(),
            capacity: cap,
            per_tenant_capacity: cap,
        }
    }

    /// Cap how many items a single tenant may queue simultaneously (clamped to `1..=capacity`).
    #[must_use]
    pub fn with_per_tenant_capacity(mut self, cap: usize) -> Self {
        self.per_tenant_capacity = cap.clamp(1, self.capacity);
        self
    }

    /// Override the wait-time aging interval (useful for deterministic unit tests).
    #[must_use]
    pub fn with_aging_step(self, aging_step: Duration) -> Self {
        self.inner.lock().aging_step = aging_step.max(Duration::from_millis(1));
        self
    }

    /// Enqueue; returns the number of items ahead of it at enqueue time.
    pub fn push(&self, priority: i32, item: T) -> Result<usize> {
        self.push_with(priority, item, |_| {})
    }

    /// Enqueue under the default tenant after running `on_queued(ahead)`.
    pub fn push_with(&self, priority: i32, item: T, on_queued: impl FnOnce(usize)) -> Result<usize> {
        self.push_for_tenant_with(None, priority, item, on_queued)
    }

    /// Enqueue for `tenant_id` after running `on_queued(ahead)` while `item` is
    /// not yet poppable, ensuring event logs record queueing strictly before dispatch.
    pub fn push_for_tenant_with(
        &self,
        tenant_id: Option<&str>,
        priority: i32,
        item: T,
        on_queued: impl FnOnce(usize),
    ) -> Result<usize> {
        let priority = priority.clamp(MIN_QUEUE_PRIORITY, MAX_QUEUE_PRIORITY);
        let tenant_key = normalize_tenant_id(tenant_id);
        let ahead = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Err(SwarmError::NoCapacity("queue closed".into()));
            }
            if inner.total_len >= self.capacity {
                return Err(SwarmError::QueueFull { capacity: self.capacity });
            }
            if let Some(existing) = inner.tenants.get(&tenant_key) {
                if existing.heap.len() >= self.per_tenant_capacity {
                    return Err(SwarmError::QueueFull { capacity: self.per_tenant_capacity });
                }
            }
            let same_tenant_ahead =
                inner.tenants.get(&tenant_key).map_or(0, |b| b.heap.iter().filter(|e| e.priority >= priority).count());
            let peer_heads = if inner.tenants.contains_key(&tenant_key) {
                inner.rr_order.len().saturating_sub(1)
            } else {
                inner.rr_order.len()
            };
            let ahead = same_tenant_ahead + peer_heads;
            on_queued(ahead);

            let seq = inner.next_seq;
            inner.next_seq += 1;
            let vclock = inner.virtual_clock;
            let is_new = !inner.tenants.contains_key(&tenant_key);
            let bucket = inner.tenants.entry(tenant_key.clone()).or_insert_with(|| TenantBucket::new(vclock, priority));
            bucket.push(Entry { priority, seq, enqueued_at: Instant::now(), item });
            if is_new {
                inner.rr_order.push_back(tenant_key);
            }
            inner.total_len += 1;
            ahead
        };
        self.notify.notify_one();
        Ok(ahead)
    }

    fn pop_locked(inner: &mut Inner<T>) -> Option<T> {
        if inner.total_len == 0 {
            return None;
        }
        let now = Instant::now();
        // Pick the active tenant with minimum WFQ virtual_start (ties broken by
        // round-robin order so quiet/newly arriving tenants alternate fairly with noisy ones).
        let mut best_pos = 0usize;
        let mut best_vs = u64::MAX;
        for (pos, key) in inner.rr_order.iter().enumerate() {
            if let Some(bucket) = inner.tenants.get(key) {
                if !bucket.heap.is_empty() && bucket.virtual_start < best_vs {
                    best_vs = bucket.virtual_start;
                    best_pos = pos;
                }
            }
        }
        let chosen_key = inner.rr_order.remove(best_pos)?;
        let aging_step = inner.aging_step;
        let mut popped = None;
        let mut still_has_items = false;
        if let Some(bucket) = inner.tenants.get_mut(&chosen_key) {
            popped = bucket.pop_aged(now, aging_step).map(|e| e.item);
            bucket.virtual_start = bucket.virtual_start.max(inner.virtual_clock).saturating_add(1);
            inner.virtual_clock = bucket.virtual_start;
            still_has_items = !bucket.heap.is_empty();
        }
        if still_has_items {
            inner.rr_order.push_back(chosen_key);
        } else {
            inner.tenants.remove(&chosen_key);
        }
        if popped.is_some() {
            inner.total_len = inner.total_len.saturating_sub(1);
        }
        popped
    }

    /// Pop without waiting.
    pub fn try_pop(&self) -> Option<T> {
        let mut inner = self.inner.lock();
        Self::pop_locked(&mut inner)
    }

    /// Wait for the next fair-queued item; `None` once closed and drained.
    pub async fn pop(&self) -> Option<T> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock();
                if let Some(item) = Self::pop_locked(&mut inner) {
                    return Some(item);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Remove the first item matching `pred` (cancellation of queued work).
    pub fn remove_where(&self, pred: impl Fn(&T) -> bool) -> Option<T> {
        let mut inner = self.inner.lock();
        let mut found = None;
        let mut emptied_key = None;
        for (key, bucket) in &mut inner.tenants {
            if !bucket.heap.iter().any(|e| pred(&e.item)) {
                continue;
            }
            let entries: Vec<Entry<T>> = std::mem::take(&mut bucket.heap).into_vec();
            let mut rest = Vec::with_capacity(entries.len().saturating_sub(1));
            let mut min_p = i32::MAX;
            let mut max_p = i32::MIN;
            let mut oldest: Option<Instant> = None;
            for e in entries {
                if found.is_none() && pred(&e.item) {
                    found = Some(e.item);
                } else {
                    min_p = min_p.min(e.priority);
                    max_p = max_p.max(e.priority);
                    oldest = Some(oldest.map_or(e.enqueued_at, |cur| cur.min(e.enqueued_at)));
                    rest.push(e);
                }
            }
            bucket.min_priority = min_p;
            bucket.max_priority = max_p;
            bucket.oldest_enqueued_at = oldest;
            bucket.heap = BinaryHeap::from(rest);
            if found.is_some() {
                if bucket.heap.is_empty() {
                    emptied_key = Some(key.clone());
                }
                break;
            }
        }
        if let Some(ref k) = emptied_key {
            inner.tenants.remove(k);
            inner.rr_order.retain(|item| item != k);
        }
        if found.is_some() {
            inner.total_len = inner.total_len.saturating_sub(1);
        }
        found
    }

    /// Items currently queued.
    pub fn len(&self) -> usize {
        self.inner.lock().total_len
    }

    /// `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Close: future pushes fail, `pop` returns `None` once drained.
    pub fn close(&self) {
        self.inner.lock().closed = true;
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn priority_then_fifo_with_backpressure() {
        let q = PriorityQueue::new(3);
        q.push(0, "a").unwrap();
        q.push(5, "b").unwrap();
        assert_eq!(q.push(0, "c").unwrap(), 2);
        assert!(matches!(q.push(9, "d"), Err(SwarmError::QueueFull { capacity: 3 })));
        assert_eq!(q.pop().await, Some("b"));
        assert_eq!(q.pop().await, Some("a"));
        assert_eq!(q.pop().await, Some("c"));
        q.close();
        assert_eq!(q.pop().await, None);
    }

    #[tokio::test]
    async fn remove_and_wakeup() {
        let q = std::sync::Arc::new(PriorityQueue::new(8));
        q.push(1, 1).unwrap();
        q.push(1, 2).unwrap();
        assert_eq!(q.remove_where(|x| *x == 1), Some(1));
        assert_eq!(q.len(), 1);
        assert_eq!(q.try_pop(), Some(2));
        let q2 = std::sync::Arc::clone(&q);
        let waiter = tokio::spawn(async move { q2.pop().await });
        tokio::task::yield_now().await;
        q.push(0, 7).unwrap();
        assert_eq!(waiter.await.unwrap(), Some(7));
    }

    #[tokio::test]
    async fn push_with_runs_hook_before_item_is_poppable() {
        let q = PriorityQueue::new(4);
        let mut hook_ahead = None;
        let ahead = q
            .push_with(2, "first", |pos| {
                assert!(q.inner.try_lock().is_none(), "queue lock must be held while emitting Queued");
                hook_ahead = Some(pos);
            })
            .unwrap();
        assert_eq!(ahead, 0);
        assert_eq!(hook_ahead, Some(0));
        assert_eq!(q.try_pop(), Some("first"));
    }

    #[test]
    fn per_tenant_wfq_prevents_noisy_tenant_starvation() {
        let q = PriorityQueue::new(32);
        for i in 0..8 {
            q.push_for_tenant_with(Some("noisy"), 10, format!("n-{i}"), |_| {}).unwrap();
        }
        q.push_for_tenant_with(Some("quiet"), 0, "q-0".into(), |_| {}).unwrap();
        q.push_for_tenant_with(Some("quiet"), 0, "q-1".into(), |_| {}).unwrap();

        let mut popped = Vec::new();
        while let Some(item) = q.try_pop() {
            popped.push(item);
        }
        // Quiet tenant must receive fair alternating WFQ slots immediately.
        assert_eq!(&popped[0..4], &["n-0", "q-0", "n-1", "q-1"]);
    }

    #[test]
    fn wait_time_aging_prevents_low_priority_starvation_within_tenant() {
        let q = PriorityQueue::new(16).with_aging_step(Duration::from_millis(5));
        q.push(0, "aged-low").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        q.push(2, "fresh-high").unwrap();
        // `aged-low` gained >= 5 age steps (effective 5 > 2), so it runs first.
        assert_eq!(q.try_pop(), Some("aged-low"));
        assert_eq!(q.try_pop(), Some("fresh-high"));
    }

    #[test]
    fn mixed_priority_fifo_tie_break_within_tenant() {
        let q = PriorityQueue::new(16).with_aging_step(Duration::from_secs(60));
        q.push(5, "a").unwrap();
        q.push(5, "b").unwrap();
        q.push(0, "c").unwrap();
        let popped: Vec<_> = std::iter::from_fn(|| q.try_pop()).collect();
        assert_eq!(popped, vec!["a", "b", "c"]);
    }
}
