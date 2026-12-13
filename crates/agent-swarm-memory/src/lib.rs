//! Secret-scanned bi-temporal versioned memory store, 32 KiB smart knowledge
//! base, and background memory consolidator.

pub mod consolidator;
pub mod knowledge;
pub mod search;
pub mod secret_guard;
pub mod store;
pub mod types;

pub use consolidator::{CompletedTaskSummary, EmbeddingProvider, HashProjectionEmbedder, MemoryConsolidator};
pub use knowledge::{
    INLINE_KNOWLEDGE_LIMIT_BYTES, IngestReport, KnowledgeBase, KnowledgeChunk, KnowledgeContext,
    KnowledgeDocumentInput, KnowledgeMode, chunk_document,
};
pub use secret_guard::{SecretFinding, SecretGuard, SecretScanReport};
pub use store::{MemoryStore, cosine_similarity};
pub use types::{
    ConsolidationReport, DEFAULT_PROPOSAL_TTL_MS, MemoryProposal, MemoryProposalRequest, MemoryRecord, MemoryScope,
    MemorySearchHit, MemorySearchQuery, ProposalStatus, SessionEntryInput,
};
