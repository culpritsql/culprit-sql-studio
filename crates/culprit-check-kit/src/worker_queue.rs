//! Qualified worker-queue evidence. The owner establishes what its historical counters measure.

use culprit_model::{EngineOwners, Severity, finding::Confidence, t};

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WorkerQueue {
    pub waiting: f64,
    pub total: Option<f64>,
    pub per_hour: Option<f64>,
    pub history: bool,
    pub severity: Severity,
    pub confidence: Confidence,
}

/// A single sighting at the moment of the scan, with nothing on record: worth watching, not acting on.
pub fn seen_once() -> String {
    t!("common.caveat.seen_once", waits = t!("core.dashboard.tile.waits"), now = t!("core.dashboard.tile.now"))
}
