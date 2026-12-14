//! Bounded priority queue with backpressure.

use agent_swarm_core::{Result, SwarmError};
use parking_lot::Mutex;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use tokio::sync::Notify;

struct Entry<T> {
    priority: i32,
    seq: u64,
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

struct Inner<T> {
    heap: BinaryHeap<Entry<T>>,
    next_seq: u64,
    closed: bool,
}

/// Bounded max-priority FIFO queue. `push` fails fast with `QUEUE_FULL`.
pub struct PriorityQueue<T> {
    inner: Mutex<Inner<T>>,
    notify: Notify,
    capacity: usize,
}

impl<T> std::fmt::Debug for PriorityQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PriorityQueue").field("len", &self.len()).field("capacity", &self.capacity).finish()
    }
}

impl<T> PriorityQueue<T> {
    /// Create a queue holding at most `capacity` items.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner { heap: BinaryHeap::new(), next_seq: 0, closed: false }),
            notify: Notify::new(),
            capacity: capacity.max(1),
        }
    }

    /// Enqueue; returns the number of items ahead of it at enqueue time.
    pub fn push(&self, priority: i32, item: T) -> Result<usize> {
        self.push_with(priority, item, |_| {})
    }

    /// Enqueue after running `on_queued(ahead)` while `item` is not yet poppable,
    /// ensuring event logs record queueing strictly before dispatch can dequeue `item`.
    pub fn push_with(&self, priority: i32, item: T, on_queued: impl FnOnce(usize)) -> Result<usize> {
        let ahead = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Err(SwarmError::NoCapacity("queue closed".into()));
            }
            if inner.heap.len() >= self.capacity {
                return Err(SwarmError::QueueFull { capacity: self.capacity });
            }
            let ahead = inner.heap.iter().filter(|e| e.priority >= priority).count();
            on_queued(ahead);
            let seq = inner.next_seq;
            inner.next_seq += 1;
            inner.heap.push(Entry { priority, seq, item });
            ahead
        };
        self.notify.notify_one();
        Ok(ahead)
    }

    /// Pop without waiting.
    pub fn try_pop(&self) -> Option<T> {
        self.inner.lock().heap.pop().map(|e| e.item)
    }

    /// Wait for the highest-priority item; `None` once closed and drained.
    pub async fn pop(&self) -> Option<T> {
        loop {
            let notified = self.notify.notified();
            {
                let mut inner = self.inner.lock();
                if let Some(e) = inner.heap.pop() {
                    return Some(e.item);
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
        let entries: Vec<Entry<T>> = std::mem::take(&mut inner.heap).into_vec();
        let mut found = None;
        let mut rest = Vec::with_capacity(entries.len());
        for e in entries {
            if found.is_none() && pred(&e.item) {
                found = Some(e.item);
            } else {
                rest.push(e);
            }
        }
        inner.heap = BinaryHeap::from(rest);
        found
    }

    /// Items currently queued.
    pub fn len(&self) -> usize {
        self.inner.lock().heap.len()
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
}
