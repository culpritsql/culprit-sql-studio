//! Observe a native statement without owning its connection or deciding its admission.

use std::{
    sync::{Arc, OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};

use culprit_protocol::read_metrics::ClientReadMetrics;

use culprit_model::Engine;
use culprit_protocol::SourceShutdown;

pub type StatementSettlement = Box<dyn FnOnce(SourceShutdown) + Send>;

pub trait StatementObserver: Send + Sync {
    /// Called after the last pre-dispatch cancellation and approval check. Dropping the settlement
    /// callback leaves this statement unfinished.
    fn statement_started(&self, owner: Engine) -> StatementSettlement;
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
    fn reader_started(&self, owner: Engine) -> ReaderObservation<Metrics>;

    /// Some interactive enrichment still runs outside an observed reader.
    fn untracked_enrichment(&self);
}

/// Provisional progress published by the original native reader.
pub struct ReadProgress {
    started: Instant,
    first_row: OnceLock<Duration>,
    pub rows: std::sync::atomic::AtomicU64,
    pub bytes: std::sync::atomic::AtomicU64,
    pub drained: std::sync::atomic::AtomicBool,
}

impl Default for ReadProgress {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            first_row: OnceLock::new(),
            rows: Default::default(),
            bytes: Default::default(),
            drained: Default::default(),
        }
    }
}

impl ReadProgress {
    /// Count a decoded row.
    pub fn row_arrived(&self) {
        self.first_row.get_or_init(|| self.started.elapsed());
        self.rows.fetch_add(1, Ordering::Relaxed);
    }

    pub fn first_row(&self) -> Option<Duration> {
        self.first_row.get().copied()
    }
}
