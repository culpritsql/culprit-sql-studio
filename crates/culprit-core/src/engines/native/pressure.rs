//! Recognize resource sampling clocks, queue observations and the resulting pressure signals.

pub trait NativePressure: Send + Sync {
    /// Only an engine with a known sampling clock can grade a utilization series.
    fn refresh_resource_signals(
        &self,
        _samples: &[crate::ResourceSample],
        _taken_at: &str,
        _minutes: Option<u32>,
        _pressure: &mut Option<crate::Pressure>,
    ) {
    }

    /// Native worker queue and source-qualified accumulated waits.
    fn worker_queue(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        None
    }
}

impl NativePressure for super::Portable {}
