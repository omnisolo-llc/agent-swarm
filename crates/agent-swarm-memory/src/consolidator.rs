//! Background memory consolidator transforming completed task summaries into
//! secret-scanned, bi-temporal durable memory records.

use crate::store::MemoryStore;
use crate::types::{ConsolidationReport, MemoryScope, SessionEntryInput};
use agent_swarm_core::{Result, SwarmError};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Optional asynchronous embedding provider for hybrid vector search.
///
/// When no provider is configured, [`MemoryConsolidator`] operates 100%
/// deterministically using SQLite FTS5 BM25 alone.
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    /// Compute fixed-dimension embeddings for each input text in order.
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>>;

    /// Vector dimensionality emitted by this provider.
    fn dimensions(&self) -> usize;
}

/// Deterministic feature-hashing embedder using SHA-256 token projection.
#[derive(Debug, Clone)]
pub struct HashProjectionEmbedder {
    dimensions: usize,
}

impl HashProjectionEmbedder {
    /// Create a deterministic projector with `dimensions` components (`8..=1024`).
    #[must_use]
    pub fn new(dimensions: usize) -> Self {
        Self { dimensions: dimensions.clamp(8, 1024) }
    }

    /// Deterministically project one text string into an L2-normalized vector.
    #[must_use]
    pub fn embed_one(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0_f32; self.dimensions];
        for tok in text.split(|c: char| !c.is_alphanumeric()).filter(|t| t.len() >= 2) {
            let digest = Sha256::digest(tok.to_ascii_lowercase().as_bytes());
            let bucket = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize % self.dimensions;
            vec[bucket] += if digest[4] & 1 == 0 { 1.0_f32 } else { -1.0_f32 };
        }
        let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > f32::EPSILON {
            for x in &mut vec {
                *x /= norm;
            }
        }
        vec
    }
}

#[async_trait]
impl EmbeddingProvider for HashProjectionEmbedder {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        Ok(texts.iter().map(|t| self.embed_one(t)).collect())
    }

    fn dimensions(&self) -> usize {
        self.dimensions
    }
}

/// Summary of a completed swarm task eligible for durable memory consolidation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedTaskSummary {
    pub task_id: String,
    pub session_id: String,
    pub namespace: String,
    #[serde(default)]
    pub key: Option<String>,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub completed_at_ms: u64,
}

impl CompletedTaskSummary {
    fn effective_key(&self) -> String {
        if let Some(k) = self.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            return k.to_owned();
        }
        let slug: String =
            self.title.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let trimmed = slug.trim_matches('-');
        if trimmed.is_empty() { format!("task-{}", self.task_id) } else { trimmed.to_owned() }
    }
}

/// Consolidates completed task summaries into secret-scanned durable memory.
pub struct MemoryConsolidator {
    store: Arc<MemoryStore>,
    embedder: Option<Arc<dyn EmbeddingProvider>>,
    scope: MemoryScope,
}

impl std::fmt::Debug for MemoryConsolidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryConsolidator")
            .field("has_embedder", &self.embedder.is_some())
            .field("scope", &self.scope)
            .finish()
    }
}

impl MemoryConsolidator {
    /// Construct a deterministic consolidator backed by `store` (no embedder required).
    #[must_use]
    pub fn new(store: Arc<MemoryStore>) -> Self {
        Self { store, embedder: None, scope: MemoryScope::Workspace }
    }

    /// Attach an optional [`EmbeddingProvider`] for hybrid vector scoring.
    #[must_use]
    pub fn with_embedder(mut self, embedder: Arc<dyn EmbeddingProvider>) -> Self {
        self.embedder = Some(embedder);
        self
    }

    /// Override the default [`MemoryScope`] applied to consolidated records.
    #[must_use]
    pub fn with_scope(mut self, scope: MemoryScope) -> Self {
        self.scope = scope;
        self
    }

    /// Consolidate completed task summaries into durable versioned memory records.
    ///
    /// Runs [`crate::secret_guard::SecretGuard`] **before** calling any
    /// [`EmbeddingProvider`], guaranteeing credentials are neither persisted
    /// nor transmitted to an embedding backend.
    pub async fn consolidate_completed_tasks(
        &self,
        tasks: &[CompletedTaskSummary],
        now_ms: u64,
    ) -> Result<ConsolidationReport> {
        let mut total = ConsolidationReport { processed: tasks.len(), ..ConsolidationReport::default() };
        let mut clean_by_ns: BTreeMap<String, Vec<(&CompletedTaskSummary, String)>> = BTreeMap::new();

        for task in tasks {
            let key = task.effective_key();
            let mut fields: Vec<&str> =
                vec![&task.namespace, &task.session_id, &task.task_id, &key, &task.title, &task.summary];
            fields.extend(task.tags.iter().map(String::as_str));
            if task.namespace.trim().is_empty()
                || task.summary.trim().is_empty()
                || self.store.secret_guard().reject_fields(&fields).is_err()
            {
                total.rejected_secrets += 1;
                continue;
            }
            clean_by_ns.entry(task.namespace.clone()).or_default().push((task, key));
        }

        for (namespace, group) in clean_by_ns {
            let embeddings = if let Some(ref embedder) = self.embedder {
                let texts: Vec<String> = group.iter().map(|(t, _)| format!("{}\n{}", t.title, t.summary)).collect();
                let vecs = embedder.embed(&texts).await?;
                if vecs.len() != group.len() {
                    return Err(SwarmError::Protocol(format!(
                        "embedding provider returned {} vectors for {} inputs",
                        vecs.len(),
                        group.len()
                    )));
                }
                for v in &vecs {
                    if v.iter().any(|x| !x.is_finite()) {
                        return Err(SwarmError::Protocol("embedding provider returned non-finite float".into()));
                    }
                }
                Some(vecs)
            } else {
                None
            };

            let entries: Vec<SessionEntryInput> = group
                .iter()
                .enumerate()
                .map(|(idx, (t, key))| SessionEntryInput {
                    session_id: t.session_id.clone(),
                    task_id: Some(t.task_id.clone()),
                    key: key.clone(),
                    title: t.title.clone(),
                    content: t.summary.clone(),
                    tags: t.tags.clone(),
                    embedding: embeddings.as_ref().map(|all| all[idx].clone()),
                })
                .collect();

            let store = Arc::clone(&self.store);
            let scope = self.scope;
            let rep = tokio::task::spawn_blocking(move || {
                store.consolidate_session_entries(&namespace, scope, &entries, now_ms)
            })
            .await
            .map_err(|e| SwarmError::Io(std::io::Error::other(format!("memory consolidation task failed: {e}"))))??;
            total.created += rep.created;
            total.updated += rep.updated;
            total.deduplicated += rep.deduplicated;
            total.rejected_secrets += rep.rejected_secrets;
            total.memory_ids.extend(rep.memory_ids);
        }

        Ok(total)
    }
}
