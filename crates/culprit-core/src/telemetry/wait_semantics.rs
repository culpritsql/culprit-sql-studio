use super::WaitCounterSnapshot;
use culprit_model::EngineId;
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

#[cfg(test)]
mod tests;
