//! Observe a native statement without owning its connection or deciding its admission.

use std::sync::Arc;

use culprit_protocol::read_metrics::ClientReadMetrics;

use culprit_model::ResolvedEngine;
use culprit_protocol::SourceShutdown;

pub type StatementSettlement = Box<dyn FnOnce(SourceShutdown) + Send>;

pub trait StatementObserver: Send + Sync {
    /// Called after the last pre-dispatch cancellation and approval check. Dropping the settlement
    /// callback leaves this statement unfinished.
    fn statement_started(&self, owner: ResolvedEngine) -> StatementSettlement;
}

/// Liveness of a previously admitted read. The caller still owns grant and request validation.
pub type ReadApproval = Arc<dyn Fn() -> bool + Send + Sync>;

/// Absolute work recorded by one owned native reader. Clones report on the same acquisition.
pub type ReaderCheckpoint<Metrics = ClientReadMetrics> = Arc<dyn Fn(u32, Option<Metrics>) + Send + Sync>;

pub struct ReaderObservation<Metrics = ClientReadMetrics> {
    pub checkpoint: ReaderCheckpoint<Metrics>,
    /// A dropped callback leaves the host observation unsettled.
    pub settle: StatementSettlement,
}

pub trait ReaderObserver<Metrics = ClientReadMetrics>: Send + Sync {
    /// The work includes establishing and configuring this reader's own session.
    fn reader_started(&self, owner: ResolvedEngine) -> ReaderObservation<Metrics>;

    /// Some interactive enrichment still runs outside an observed reader.
    fn untracked_enrichment(&self);
}

/// Provisional progress published by the original native reader.
#[derive(Default)]
pub struct ReadProgress {
    pub rows: std::sync::atomic::AtomicU64,
    pub bytes: std::sync::atomic::AtomicU64,
    pub drained: std::sync::atomic::AtomicBool,
}
