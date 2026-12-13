//! Smart 32 KiB Knowledge Base: serves documents `<= 32_768` bytes inline
//! directly and chunks larger documents for FTS5 BM25 + cosine vector retrieval.

use crate::search::{cosine_similarity, normalize_bm25, sanitize_fts5_query};
use crate::secret_guard::SecretGuard;
pub use crate::types::{IngestReport, KnowledgeChunk, KnowledgeContext, KnowledgeDocumentInput, KnowledgeMode};
use agent_swarm_core::{Result, SwarmError};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::path::Path;

/// Exact byte threshold separating direct inline context from chunked retrieval.
pub const INLINE_KNOWLEDGE_LIMIT_BYTES: usize = 32_768;
pub const DEFAULT_CHUNK_BYTES: usize = 1_536;
pub const DEFAULT_CHUNK_OVERLAP_BYTES: usize = 192;

const KNOWLEDGE_SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS knowledge_docs (
    doc_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, title TEXT NOT NULL,
    byte_len INTEGER NOT NULL, is_chunked INTEGER NOT NULL, inline_content TEXT,
    metadata_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS knowledge_chunks (
    chunk_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL REFERENCES knowledge_docs(doc_id) ON DELETE CASCADE,
    namespace TEXT NOT NULL, title TEXT NOT NULL, chunk_index INTEGER NOT NULL,
    text TEXT NOT NULL, embedding_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_kchunks_doc ON knowledge_chunks(doc_id, chunk_index);
CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts USING fts5(
    chunk_id UNINDEXED, doc_id UNINDEXED, namespace UNINDEXED, title, text, tokenize = 'porter unicode61'
);
"#;

fn map_sql_err(err: rusqlite::Error) -> SwarmError {
    SwarmError::Io(std::io::Error::other(format!("knowledge sqlite error: {err}")))
}

fn snap_char_boundary(s: &str, idx: usize, ceil: bool) -> usize {
    let mut i = idx.min(s.len());
    while (if ceil { i < s.len() } else { i > 0 }) && !s.is_char_boundary(i) {
        if ceil {
            i += 1
        } else {
            i -= 1
        };
    }
    i
}

/// Deterministically split `content` into overlapping UTF-8-safe chunks.
#[must_use]
pub fn chunk_document(content: &str, max_chunk_bytes: usize, overlap_bytes: usize) -> Vec<String> {
    let target = max_chunk_bytes.max(64);
    let overlap = overlap_bytes.min(target / 2);
    if content.len() <= target {
        return vec![content.to_owned()];
    }
    let (mut chunks, mut start) = (Vec::new(), 0);
    while start < content.len() {
        let raw_end = snap_char_boundary(content, start.saturating_add(target), false);
        let end = if raw_end >= content.len() {
            content.len()
        } else {
            let slice = &content[start..raw_end];
            let min_cut = slice.len() / 2;
            slice
                .rfind("\n\n")
                .filter(|&p| p >= min_cut)
                .or_else(|| slice.rfind('\n').filter(|&p| p >= min_cut))
                .or_else(|| slice.rfind(char::is_whitespace).filter(|&p| p >= min_cut))
                .map_or(raw_end, |p| start + p)
        };
        let end = if end <= start { raw_end.max(snap_char_boundary(content, start + 1, true)) } else { end };
        let piece = content[start..end].trim();
        if !piece.is_empty() {
            chunks.push(piece.to_owned());
        }
        if end >= content.len() {
            break;
        }
        let next = snap_char_boundary(content, end.saturating_sub(overlap), true);
        start = if next <= start { end } else { next };
    }
    chunks
}

/// SQLite-backed Smart 32 KiB Knowledge Base with secret scanning and hybrid retrieval.
pub struct KnowledgeBase {
    conn: Mutex<Connection>,
    guard: SecretGuard,
    chunk_bytes: usize,
    overlap_bytes: usize,
}

impl std::fmt::Debug for KnowledgeBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnowledgeBase").finish_non_exhaustive()
    }
}

impl KnowledgeBase {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        Self::init(Connection::open(path).map_err(map_sql_err)?, SecretGuard::new())
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(map_sql_err)?, SecretGuard::new())
    }

    #[must_use]
    pub fn with_secret_guard(mut self, guard: SecretGuard) -> Self {
        self.guard = guard;
        self
    }

    #[must_use]
    pub fn with_chunk_sizing(mut self, chunk_bytes: usize, overlap_bytes: usize) -> Self {
        self.chunk_bytes = chunk_bytes.max(64);
        self.overlap_bytes = overlap_bytes.min(self.chunk_bytes / 2);
        self
    }

    fn init(conn: Connection, guard: SecretGuard) -> Result<Self> {
        conn.execute_batch(KNOWLEDGE_SCHEMA_SQL).map_err(map_sql_err)?;
        Ok(Self {
            conn: Mutex::new(conn),
            guard,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            overlap_bytes: DEFAULT_CHUNK_OVERLAP_BYTES,
        })
    }

    /// Ingest a knowledge document with fail-closed secret scanning and 32 KiB boundary enforcement.
    pub fn ingest(
        &self,
        doc: KnowledgeDocumentInput,
        chunk_embeddings: Option<&[Vec<f32>]>,
        now_ms: u64,
    ) -> Result<IngestReport> {
        if doc.doc_id.trim().is_empty() || doc.namespace.trim().is_empty() || doc.content.is_empty() {
            return Err(SwarmError::InvalidRequest("doc_id, namespace, and content must not be empty".into()));
        }
        let mut scan_fields: Vec<&str> = vec![&doc.title, &doc.content];
        scan_fields.extend(doc.metadata.values().map(String::as_str));
        self.guard.reject_fields(&scan_fields)?;

        let byte_len = doc.content.len();
        let is_chunked = byte_len > INLINE_KNOWLEDGE_LIMIT_BYTES;
        let meta_json = serde_json::to_string(&doc.metadata)?;
        let chunks = if is_chunked {
            chunk_document(&doc.content, self.chunk_bytes, self.overlap_bytes)
        } else {
            vec![doc.content.clone()]
        };

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(map_sql_err)?;
        tx.execute("DELETE FROM knowledge_chunks_fts WHERE doc_id=?1", params![doc.doc_id]).map_err(map_sql_err)?;
        tx.execute("DELETE FROM knowledge_chunks WHERE doc_id=?1", params![doc.doc_id]).map_err(map_sql_err)?;
        tx.execute(
            "INSERT INTO knowledge_docs VALUES (?1,?2,?3,?4,?5,?6,?7,?8) \
             ON CONFLICT(doc_id) DO UPDATE SET namespace=excluded.namespace, title=excluded.title, \
             byte_len=excluded.byte_len, is_chunked=excluded.is_chunked, inline_content=excluded.inline_content, \
             metadata_json=excluded.metadata_json, updated_at_ms=excluded.updated_at_ms",
            params![
                doc.doc_id,
                doc.namespace,
                doc.title,
                byte_len as i64,
                i64::from(is_chunked),
                (!is_chunked).then_some(doc.content.as_str()),
                meta_json,
                now_ms as i64,
            ],
        )
        .map_err(map_sql_err)?;

        for (idx, text) in chunks.iter().enumerate() {
            let chunk_id = format!("{}#{idx}", doc.doc_id);
            let emb_json = chunk_embeddings.and_then(|all| all.get(idx)).map(serde_json::to_string).transpose()?;
            tx.execute(
                "INSERT INTO knowledge_chunks VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![chunk_id, doc.doc_id, doc.namespace, doc.title, idx as i64, text, emb_json],
            )
            .map_err(map_sql_err)?;
            tx.execute(
                "INSERT INTO knowledge_chunks_fts (chunk_id,doc_id,namespace,title,text) VALUES (?1,?2,?3,?4,?5)",
                params![chunk_id, doc.doc_id, doc.namespace, doc.title, text],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;
        let mode =
            if is_chunked { KnowledgeMode::Chunked { chunk_count: chunks.len() } } else { KnowledgeMode::Inline };
        Ok(IngestReport { doc_id: doc.doc_id, byte_len, mode })
    }

    /// Return full inline context when `<= 32_768` bytes, else top-K hybrid ranked passages.
    pub fn retrieve_context(
        &self,
        doc_id: &str,
        query: &str,
        query_embedding: Option<&[f32]>,
        top_k: usize,
    ) -> Result<KnowledgeContext> {
        let conn = self.conn.lock();
        let (title, byte_len, is_chunked, inline_content) = conn
            .query_row(
                "SELECT title, byte_len, is_chunked, inline_content FROM knowledge_docs WHERE doc_id=?1",
                params![doc_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? as usize,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("knowledge doc not found: {doc_id}")))?;
        if !is_chunked {
            return Ok(KnowledgeContext::Inline {
                doc_id: doc_id.to_owned(),
                title,
                content: inline_content.unwrap_or_default(),
                byte_len,
            });
        }
        let passages = search_chunks_locked(&conn, Some(doc_id), None, query, query_embedding, top_k.clamp(1, 50))?;
        Ok(KnowledgeContext::Retrieved { doc_id: doc_id.to_owned(), title, total_bytes: byte_len, passages })
    }

    /// Search across all knowledge chunks inside `namespace`.
    pub fn search_namespace(
        &self,
        namespace: &str,
        query: &str,
        query_embedding: Option<&[f32]>,
        top_k: usize,
    ) -> Result<Vec<KnowledgeChunk>> {
        search_chunks_locked(&self.conn.lock(), None, Some(namespace), query, query_embedding, top_k.clamp(1, 50))
    }
}

type RawChunk = (String, usize, String, String, Option<Vec<f32>>);

fn search_chunks_locked(
    conn: &Connection,
    doc_id: Option<&str>,
    namespace: Option<&str>,
    query: &str,
    query_embedding: Option<&[f32]>,
    top_k: usize,
) -> Result<Vec<KnowledgeChunk>> {
    let mut bm25_map: HashMap<String, f64> = HashMap::new();
    let mut chunks_map: HashMap<String, RawChunk> = HashMap::new();

    if let Some(fts_query) = sanitize_fts5_query(query) {
        let mut stmt = conn
            .prepare(
                "SELECT c.chunk_id,c.doc_id,c.chunk_index,c.title,c.text,c.embedding_json,bm25(knowledge_chunks_fts) \
                 FROM knowledge_chunks_fts JOIN knowledge_chunks c ON c.chunk_id=knowledge_chunks_fts.chunk_id \
                 WHERE knowledge_chunks_fts MATCH ?1 AND (?2 IS NULL OR c.doc_id=?2) AND (?3 IS NULL OR c.namespace=?3) \
                 ORDER BY 7 ASC LIMIT ?4",
            )
            .map_err(map_sql_err)?;
        for item in stmt
            .query_map(params![fts_query, doc_id, namespace, (top_k * 4) as i64], |r| {
                let emb = r.get::<_, Option<String>>(5)?.and_then(|s| serde_json::from_str::<Vec<f32>>(&s).ok());
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get(1)?, r.get::<_, i64>(2)? as usize, r.get(3)?, r.get(4)?, emb),
                    r.get::<_, f64>(6)?,
                ))
            })
            .map_err(map_sql_err)?
        {
            let (cid, raw, score) = item.map_err(map_sql_err)?;
            bm25_map.insert(cid.clone(), normalize_bm25(score));
            chunks_map.insert(cid, raw);
        }
    }

    if let Some(qvec) = query_embedding {
        let mut stmt = conn
            .prepare(
                "SELECT chunk_id,doc_id,chunk_index,title,text,embedding_json FROM knowledge_chunks \
                 WHERE embedding_json IS NOT NULL AND (?1 IS NULL OR doc_id=?1) AND (?2 IS NULL OR namespace=?2)",
            )
            .map_err(map_sql_err)?;
        for item in stmt
            .query_map(params![doc_id, namespace], |r| {
                let emb = r.get::<_, Option<String>>(5)?.and_then(|s| serde_json::from_str::<Vec<f32>>(&s).ok());
                Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get::<_, i64>(2)? as usize, r.get(3)?, r.get(4)?, emb)))
            })
            .map_err(map_sql_err)?
        {
            let (cid, raw) = item.map_err(map_sql_err)?;
            if raw.4.as_deref().and_then(|e| cosine_similarity(qvec, e)).is_some() {
                chunks_map.entry(cid).or_insert(raw);
            }
        }
    }

    let mut ranked: Vec<KnowledgeChunk> = chunks_map
        .into_iter()
        .map(|(cid, (did, cidx, title, text, emb))| {
            let bm25_score = bm25_map.get(&cid).copied().unwrap_or(0.0);
            let cosine_score = query_embedding.and_then(|q| emb.as_deref().and_then(|e| cosine_similarity(q, e)));
            let hybrid_score = match cosine_score {
                Some(cos) if !query.trim().is_empty() => 0.6 * bm25_score + 0.4 * ((cos + 1.0) * 0.5),
                Some(cos) => (cos + 1.0) * 0.5,
                None => bm25_score,
            };
            KnowledgeChunk { doc_id: did, chunk_index: cidx, title, text, bm25_score, cosine_score, hybrid_score }
        })
        .collect();
    ranked.sort_by(|a, b| b.hybrid_score.total_cmp(&a.hybrid_score).then_with(|| a.chunk_index.cmp(&b.chunk_index)));
    ranked.truncate(top_k);
    Ok(ranked)
}
