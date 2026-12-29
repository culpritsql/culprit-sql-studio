//! The local capture owner supplies authenticated ranges to the archive worker.
use async_trait::async_trait;
use culprit_model::{Result, error::NamedRule};

/// A durable remote acknowledgement for an unpinned local capture. Selection
/// is advisory. Eviction still requires the authenticated range and a fresh pin check.
pub struct ArchivedCapture {
    pub observation_id: String,
    pub range_id: String,
    pub manifest_sha256: String,
    /// What the capture takes in the Outbox. Its manifest has a receipt for every row, so it grows with this.
    pub bytes: u64,
}

#[async_trait]
pub trait ArchiveOutbox<Contract, Prepared, Committed>: Send + Sync {
    fn recovery_store_id(&self) -> Option<&str>;
    /// Changes with every write to the Outbox. Until then `next_archive` and `next_eviction` that found nothing would find
    /// nothing again, apart from what isn't written, such as the end of a source's read.
    fn written(&self) -> u64;
    /// The captures that have waited longest, oldest first. The archive gets them in this order.
    async fn next_archive(&self, limit: u32) -> Result<Vec<String>>;
    async fn prepare_archive(&self, observation: &str, contract: Contract) -> Result<Prepared>;
    async fn mark_archived(&self, range: &Committed) -> Result<()>;
    async fn quarantine_archive(&self, observation: &str, rule: Option<NamedRule>) -> Result<()>;
    /// The archive has this capture, but delivery to the warehouse has set it aside. So nobody who reads there knows what it
    /// says. The Outbox leaves out only what a reader has already, so it has to know.
    async fn note_set_aside(&self, observation: &str) -> Result<()>;
    /// The Outbox quarantines a capture itself when it finds the files damaged.
    async fn is_quarantined(&self, observation: &str) -> Result<bool>;
    async fn next_eviction(&self, limit: u32) -> Result<Vec<ArchivedCapture>>;
    async fn evict(&self, range: &Committed) -> Result<bool>;
}
