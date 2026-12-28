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

/// How an engine grades its resource samples and judges its own worker queue.
pub trait OwnPressure {
    fn refresh_resource_signals<Role>(
        samples: &[culprit_model::resources::ResourceSample<Role>],
        taken_at: &str,
        minutes: Option<u32>,
        signals: &mut Vec<culprit_model::resources::Signal>,
    );

    fn worker_queue<'q, P: 'q, C: 'q, V: 'q, W: culprit_model::waits::RecordedWait + 'q>(
        server: &culprit_model::ServerInfo,
        pressure: &culprit_model::resources::Pressure,
        taken_at: &str,
        applications: impl Iterator<Item = &'q culprit_model::workload::QueryStat<P, C, V, W>>,
    ) -> Option<WorkerQueue>;
}
