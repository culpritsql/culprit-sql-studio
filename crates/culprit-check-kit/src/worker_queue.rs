//! Qualified worker-queue evidence. The owner establishes what its historical counters measure.

use culprit_model::{EngineOwners, Severity, finding::Confidence, t};

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WorkerQueue {
    pub waiting: f64,
    pub total: Option<f64>,
    /// The hours in which that total was counted, at the most.
    pub hours: Option<f64>,
    pub per_hour: Option<f64>,
    pub history: bool,
    pub severity: Severity,
    pub confidence: Confidence,
}

/// A single sighting at the moment of the scan, with nothing on record: worth watching, not acting on.
pub fn seen_once() -> String {
    t!("common.caveat.seen_once", waits = t!("core.dashboard.tile.waits"), now = t!("core.dashboard.tile.now"))
}

/// The engine's own words about connections that wait for a worker. `None` where the shared words are enough.
#[derive(Clone, Copy, Default)]
pub struct WorkerPressureWords {
    pub idle: Option<fn() -> String>,
    pub fix: Option<fn() -> String>,
    pub queue: Option<QueueWords>,
}

pub type QueueWords = fn(WorkerQueue, &str) -> crate::Words;
