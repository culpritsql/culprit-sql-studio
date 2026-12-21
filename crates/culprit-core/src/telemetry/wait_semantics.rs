use super::WaitCounterSnapshot;
use culprit_model::EngineId;
use culprit_protocol::wait_semantics::WaitCounterObservation;
use culprit_protocol::wait_semantics::counters::WaitCounterRead;

/// Apply only the rules registered for the actual owner, including for a context-free scan.
pub fn checked_wait_counters<'a>(read: &'a WaitCounterSnapshot, engine: &EngineId) -> Option<WaitCounterRead<'a>> {
    read.checked_for(engine, crate::engines::native_spec_for_id(engine).wait_rules())
}

/// Bind portable counter evidence to the native mechanism and admitted collection.
pub trait WaitCounterBinding {
    fn is_valid_for(&self, engine: culprit_model::EngineId) -> bool;
    fn fits_source(&self, source: &super::CollectionDescription) -> bool;
}

impl WaitCounterBinding for WaitCounterObservation {
    fn is_valid_for(&self, engine: culprit_model::EngineId) -> bool {
        self.is_valid() && self.matches_mechanism(crate::engines::native_spec_for_id(&engine).wait_rules())
    }

    fn fits_source(&self, source: &super::CollectionDescription) -> bool {
        crate::engines::native_spec_for_id(&source.target.engine()).samples().wait_counter_fits_source(self, source)
    }
}

#[cfg(test)]
mod tests;
