//! The local capture owner supplies authenticated ranges to the archive worker.
use async_trait::async_trait;
use culprit_model::{Result, error::NamedRule};

use crate::OutboxCaptureState;

pub struct ArchiveCandidate {
    pub observation_id: String,
    pub state: OutboxCaptureState,
}

pub struct ArchivePage {
    pub entries: Vec<ArchiveCandidate>,
    pub next_cursor: Option<String>,
}

#[async_trait]
pub trait ArchiveOutbox<Contract, Prepared, Committed>: Send + Sync {
    fn recovery_store_id(&self) -> Option<&str>;
    async fn next_archive(&self) -> Result<Option<String>>;
    async fn prepare_archive(&self, observation: &str, contract: Contract) -> Result<Prepared>;
    async fn mark_archived(&self, range: &Committed) -> Result<()>;
    async fn quarantine_archive(&self, observation: &str, rule: Option<NamedRule>) -> Result<()>;
    async fn archive_page(&self, limit: u32, cursor: Option<&str>) -> Result<ArchivePage>;
    async fn eviction_candidate(&self, observation: &str) -> Result<Option<bool>>;
    async fn archive_range(&self, observation: &str) -> Result<Option<String>>;
    async fn evict(&self, range: &Committed) -> Result<bool>;
}
