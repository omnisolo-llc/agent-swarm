//! Teammate pub/sub mesh: typed topics, a pluggable [`TeammateMesh`] trait and an in-process
//! broadcast implementation with a bounded per-topic replay ring buffer.
//!
//! External brokers (NATS, Redis, ...) plug in by implementing [`TeammateMesh`]; the default
//! build stays broker-free and adds no networking dependencies.

use std::collections::{HashMap, VecDeque};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::error::{Result, WorkflowError};

/// Well-known topic carrying task-queue lifecycle events.
pub const TOPIC_TASKS: &str = "mesh:tasks";
/// Well-known topic carrying deliberation phase transitions.
pub const TOPIC_DELIBERATION: &str = "mesh:deliberation";
/// Well-known topic carrying operational alerts.
pub const TOPIC_ALERTS: &str = "mesh:alerts";

/// A mesh topic; serialized as its plain string name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum MeshTopic {
    /// `mesh:tasks`
    Tasks,
    /// `mesh:deliberation`
    Deliberation,
    /// `mesh:alerts`
    Alerts,
    /// Any other non-empty topic name.
    Custom(String),
}

impl MeshTopic {
    /// Topic name as it appears on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tasks => TOPIC_TASKS,
            Self::Deliberation => TOPIC_DELIBERATION,
            Self::Alerts => TOPIC_ALERTS,
            Self::Custom(name) => name,
        }
    }
}

impl From<String> for MeshTopic {
    fn from(name: String) -> Self {
        match name.as_str() {
            TOPIC_TASKS => Self::Tasks,
            TOPIC_DELIBERATION => Self::Deliberation,
            TOPIC_ALERTS => Self::Alerts,
            _ => Self::Custom(name),
        }
    }
}

impl From<&str> for MeshTopic {
    fn from(name: &str) -> Self {
        name.to_owned().into()
    }
}

impl From<MeshTopic> for String {
    fn from(topic: MeshTopic) -> Self {
        topic.as_str().to_owned()
    }
}

/// One message on the mesh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshEvent {
    /// Unique event id.
    pub event_id: String,
    /// Topic the event was published on.
    pub topic: MeshTopic,
    /// Publishing agent (or subsystem) id.
    pub sender_id: String,
    /// Application-defined event kind, e.g. `phase_transition`.
    pub kind: String,
    /// Event body.
    pub payload: Value,
    /// Publish time in epoch milliseconds.
    pub timestamp_ms: i64,
}

impl MeshEvent {
    /// Creates an event with a fresh random id.
    pub fn new(
        topic: impl Into<MeshTopic>,
        sender_id: impl Into<String>,
        kind: impl Into<String>,
        payload: Value,
        timestamp_ms: i64,
    ) -> Self {
        Self {
            event_id: uuid::Uuid::new_v4().to_string(),
            topic: topic.into(),
            sender_id: sender_id.into(),
            kind: kind.into(),
            payload,
            timestamp_ms,
        }
    }
}

/// A subscription yielding replayed history first, then live events, without gaps or duplicates.
pub struct MeshSubscription {
    replay: VecDeque<MeshEvent>,
    rx: broadcast::Receiver<MeshEvent>,
    lagged: u64,
}

impl MeshSubscription {
    /// Builds a subscription from a replay snapshot and a live receiver.
    pub fn new(replay: Vec<MeshEvent>, rx: broadcast::Receiver<MeshEvent>) -> Self {
        Self { replay: replay.into(), rx, lagged: 0 }
    }

    /// Next event; `None` once the mesh is dropped and the backlog is drained.
    pub async fn recv(&mut self) -> Option<MeshEvent> {
        if let Some(event) = self.replay.pop_front() {
            return Some(event);
        }
        loop {
            match self.rx.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(n)) => self.lagged += n,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// Next already-available event without waiting.
    pub fn try_recv(&mut self) -> Option<MeshEvent> {
        if let Some(event) = self.replay.pop_front() {
            return Some(event);
        }
        loop {
            match self.rx.try_recv() {
                Ok(event) => return Some(event),
                Err(broadcast::error::TryRecvError::Lagged(n)) => self.lagged += n,
                Err(_) => return None,
            }
        }
    }

    /// Number of live events dropped because this subscriber fell behind.
    pub fn lagged(&self) -> u64 {
        self.lagged
    }
}

/// Publish/subscribe contract between teammates.
pub trait TeammateMesh: Send + Sync {
    /// Publishes `event` to its topic.
    fn publish(&self, event: MeshEvent) -> Result<()>;
    /// Subscribes to `topic`; late joiners first receive the recent replay window.
    fn subscribe(&self, topic: &MeshTopic) -> MeshSubscription;
    /// Snapshot of the most recent events on `topic`, oldest first.
    fn replay(&self, topic: &MeshTopic) -> Vec<MeshEvent>;
}

struct TopicState {
    tx: broadcast::Sender<MeshEvent>,
    ring: VecDeque<MeshEvent>,
}

/// Default maximum number of distinct topics retained simultaneously by [`LocalBroadcastMesh`].
pub const DEFAULT_MAX_TOPICS: usize = 1024;

/// In-process mesh built on `tokio::sync::broadcast` plus a bounded replay ring per topic.
pub struct LocalBroadcastMesh {
    topics: Mutex<HashMap<String, TopicState>>,
    replay_capacity: usize,
    channel_capacity: usize,
    max_topics: usize,
}

impl LocalBroadcastMesh {
    /// Creates a mesh keeping `replay_capacity` events per topic and buffering
    /// `channel_capacity` live events per subscriber (both clamped to at least 1).
    pub fn new(replay_capacity: usize, channel_capacity: usize) -> Self {
        Self {
            topics: Mutex::new(HashMap::new()),
            replay_capacity: replay_capacity.max(1),
            channel_capacity: channel_capacity.max(1),
            max_topics: DEFAULT_MAX_TOPICS,
        }
    }

    /// Override the maximum number of retained topics (clamped to at least 1).
    #[must_use]
    pub fn with_max_topics(mut self, max_topics: usize) -> Self {
        self.max_topics = max_topics.max(1);
        self
    }

    fn prune_inactive(map: &mut HashMap<String, TopicState>) {
        map.retain(|_, s| s.tx.receiver_count() > 0 || !s.ring.is_empty());
    }

    fn state<'a>(&self, map: &'a mut HashMap<String, TopicState>, topic: &MeshTopic) -> &'a mut TopicState {
        let cap = self.channel_capacity;
        map.entry(topic.as_str().to_owned())
            .or_insert_with(|| TopicState { tx: broadcast::channel(cap).0, ring: VecDeque::new() })
    }
}

impl Default for LocalBroadcastMesh {
    fn default() -> Self {
        Self::new(256, 1024)
    }
}

impl TeammateMesh for LocalBroadcastMesh {
    fn publish(&self, event: MeshEvent) -> Result<()> {
        if event.topic.as_str().trim().is_empty() {
            return Err(WorkflowError::Mesh("topic must not be empty".into()));
        }
        if event.sender_id.trim().is_empty() || event.kind.trim().is_empty() {
            return Err(WorkflowError::Mesh("sender_id and kind must not be empty".into()));
        }
        let mut map = self.topics.lock();
        if !map.contains_key(event.topic.as_str()) {
            Self::prune_inactive(&mut map);
            if map.len() >= self.max_topics {
                return Err(WorkflowError::Mesh(format!("topic limit reached ({})", self.max_topics)));
            }
        }
        let state = self.state(&mut map, &event.topic);
        if state.ring.len() == self.replay_capacity {
            state.ring.pop_front();
        }
        state.ring.push_back(event.clone());
        // Sent while holding the lock so subscribe() can never observe an event twice or miss one.
        let _ = state.tx.send(event); // no live receivers is fine
        Ok(())
    }

    fn subscribe(&self, topic: &MeshTopic) -> MeshSubscription {
        if topic.as_str().trim().is_empty() {
            let (_tx, rx) = broadcast::channel(1);
            return MeshSubscription::new(Vec::new(), rx);
        }
        let mut map = self.topics.lock();
        Self::prune_inactive(&mut map);
        if !map.contains_key(topic.as_str()) && map.len() >= self.max_topics {
            let (_tx, rx) = broadcast::channel(1);
            return MeshSubscription::new(Vec::new(), rx);
        }
        let state = self.state(&mut map, topic);
        MeshSubscription::new(state.ring.iter().cloned().collect(), state.tx.subscribe())
    }

    fn replay(&self, topic: &MeshTopic) -> Vec<MeshEvent> {
        let map = self.topics.lock();
        map.get(topic.as_str()).map(|s| s.ring.iter().cloned().collect()).unwrap_or_default()
    }
}
