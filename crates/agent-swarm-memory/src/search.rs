//! Hybrid FTS5 BM25 + cosine vector scoring helpers shared by memory and knowledge search.

use crate::types::{MemoryRecord, MemorySearchHit, MemorySearchQuery, row_to_record};
use agent_swarm_core::{Result, SwarmError};
use rusqlite::{Connection, params};
use std::collections::HashMap;

pub(crate) const RECORD_COLS: &str = "memory_id, namespace, scope, key, version, title, content, content_hash, \
    tags_json, source_task_id, created_at_ms, valid_from_ms, valid_until_ms, superseded_by, embedding_json";

/// Cosine similarity in `[-1.0, 1.0]` for two equal-length non-zero vectors.
#[must_use]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> Option<f64> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    let (mut dot, mut na, mut nb) = (0.0_f64, 0.0_f64, 0.0_f64);
    for (&x, &y) in a.iter().zip(b.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let (xf, yf) = (f64::from(x), f64::from(y));
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    (na > f64::EPSILON && nb > f64::EPSILON).then(|| (dot / (na.sqrt() * nb.sqrt())).clamp(-1.0, 1.0))
}

pub(crate) fn sanitize_fts5_query(raw: &str) -> Option<String> {
    let toks: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{t}\""))
        .collect();
    (!toks.is_empty()).then(|| toks.join(" OR "))
}

pub(crate) fn normalize_bm25(raw_bm25: f64) -> f64 {
    let rel = (-raw_bm25).max(0.0);
    rel / (1.0 + rel)
}

fn map_sql_err(err: rusqlite::Error) -> SwarmError {
    SwarmError::Io(std::io::Error::other(format!("memory sqlite error: {err}")))
}

pub(crate) fn search_records_locked(conn: &Connection, query: &MemorySearchQuery) -> Result<Vec<MemorySearchHit>> {
    let limit = query.limit.clamp(1, 200);
    let weight = f64::from(query.vector_weight.clamp(0.0, 1.0));
    let mut bm25_by_id: HashMap<String, f64> = HashMap::new();
    let mut records_by_id: HashMap<String, MemoryRecord> = HashMap::new();
    let as_of = query.as_of_ms.map(|v| v as i64);

    if let Some(fts_query) = sanitize_fts5_query(&query.text) {
        let mut stmt = conn
            .prepare(
                "SELECT r.memory_id,r.namespace,r.scope,r.key,r.version,r.title,r.content,r.content_hash,\
                 r.tags_json,r.source_task_id,r.created_at_ms,r.valid_from_ms,r.valid_until_ms,\
                 r.superseded_by,r.embedding_json,bm25(memory_records_fts) \
                 FROM memory_records_fts JOIN memory_records r ON r.memory_id=memory_records_fts.memory_id \
                 WHERE memory_records_fts MATCH ?1 AND (?2 IS NULL OR r.namespace=?2) \
                 AND ((?3 IS NULL AND r.valid_until_ms IS NULL) OR (?3 IS NOT NULL AND r.valid_from_ms<=?3 \
                      AND (r.valid_until_ms IS NULL OR r.valid_until_ms>?3))) ORDER BY 16 ASC LIMIT ?4",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![fts_query, query.namespace.as_deref(), as_of, (limit * 4) as i64], |r| {
                Ok((row_to_record(r)?, r.get::<_, f64>(15)?))
            })
            .map_err(map_sql_err)?;
        for item in rows {
            let (rec, raw_bm25) = item.map_err(map_sql_err)?;
            bm25_by_id.insert(rec.memory_id.clone(), normalize_bm25(raw_bm25));
            records_by_id.insert(rec.memory_id.clone(), rec);
        }
    }

    if let Some(ref qvec) = query.query_embedding {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {RECORD_COLS} FROM memory_records WHERE embedding_json IS NOT NULL \
                 AND (?1 IS NULL OR namespace=?1) AND ((?2 IS NULL AND valid_until_ms IS NULL) \
                 OR (?2 IS NOT NULL AND valid_from_ms<=?2 AND (valid_until_ms IS NULL OR valid_until_ms>?2)))"
            ))
            .map_err(map_sql_err)?;
        for item in stmt.query_map(params![query.namespace.as_deref(), as_of], row_to_record).map_err(map_sql_err)? {
            let rec = item.map_err(map_sql_err)?;
            if rec.embedding.as_deref().and_then(|e| cosine_similarity(qvec, e)).is_some() {
                records_by_id.entry(rec.memory_id.clone()).or_insert(rec);
            }
        }
    }

    let mut hits: Vec<MemorySearchHit> = records_by_id
        .into_values()
        .map(|rec| {
            let bm25_score = bm25_by_id.get(&rec.memory_id).copied().unwrap_or(0.0);
            let cosine_score = query
                .query_embedding
                .as_deref()
                .and_then(|q| rec.embedding.as_deref().and_then(|e| cosine_similarity(q, e)));
            let hybrid_score = match cosine_score {
                Some(cos) if !query.text.trim().is_empty() => {
                    (1.0 - weight) * bm25_score + weight * ((cos + 1.0) * 0.5)
                }
                Some(cos) => (cos + 1.0) * 0.5,
                None => bm25_score,
            };
            MemorySearchHit { record: rec, bm25_score, cosine_score, hybrid_score }
        })
        .collect();
    hits.sort_by(|a, b| {
        b.hybrid_score
            .total_cmp(&a.hybrid_score)
            .then_with(|| b.record.version.cmp(&a.record.version))
            .then_with(|| a.record.memory_id.cmp(&b.record.memory_id))
    });
    hits.truncate(limit);
    Ok(hits)
}
