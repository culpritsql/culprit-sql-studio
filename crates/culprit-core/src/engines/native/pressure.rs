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

    /// Engine-declared worker/connection pressure wording; unregistered engines use neutral portable defaults.
    fn worker_pressure_words(&self) -> culprit_checks::worker_pressure::WordsPolicy {
        culprit_checks::worker_pressure::WordsPolicy::NEUTRAL
    }

    /// How many tasks this row shows waiting for a worker, and for how long if the server measures that. `None` if it
    /// shows none.
    fn waiting_for_a_worker(&self, _row: &crate::Observation) -> Option<culprit_check_kit::incident_limit::Extent> {
        None
    }

    /// Only the native source owner defines connection-counter populations and optional same-read clocks.
    fn connection_outcome_profile(
        &self,
        _source: &str,
        _counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        None
    }
}

impl NativePressure for super::Portable {}
