//! Whether the read that a wait counter names could have counted it.

pub trait NativeSamples: Send + Sync {
    fn wait_counter_fits_source(
        &self,
        _row: &culprit_protocol::wait_semantics::WaitCounterObservation,
        _source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        false
    }
}

impl NativeSamples for super::Portable {}
