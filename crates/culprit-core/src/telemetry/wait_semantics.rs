use super::{CollectionDescription, StateSnapshotDescription};
use crate::{engines::wait_counters::WaitCounterEngine, facts::EngineFact};
use culprit_model::{EngineId, Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::{
    ObservationReadContext,
    source_observation::ScopeProof,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};

/// The exact counters of one read. Their scope is a fact of the engine that owns them.
pub type WaitCounterSnapshot = culprit_protocol::wait_semantics::snapshot::WaitCounterSnapshot<EngineFact>;

/// Apply only the rules registered for the actual owner, including for a context-free scan.
pub fn checked_wait_counters<'a>(read: &'a WaitCounterSnapshot, engine: &EngineId) -> Option<WaitCounterRead<'a>> {
    read.checked_for(engine, crate::own_policies(engine).wait_rules)
}

/// Bind portable counter evidence to the native mechanism and admitted collection.
pub trait WaitCounterBinding {
    fn is_valid_for(&self, engine: EngineId) -> bool;
    fn fits_source(&self, source: &CollectionDescription) -> bool;
}

impl WaitCounterBinding for WaitCounterObservation {
    fn is_valid_for(&self, engine: EngineId) -> bool {
        self.is_valid() && self.matches_mechanism(crate::own_policies(&engine).wait_rules)
    }

    fn fits_source(&self, source: &CollectionDescription) -> bool {
        source.wait_counter_read().is_some_and(|read| {
            read.scope.is_none_or(|scope| scope.scope_partition_is_consistent(source, read.snapshot))
                && (read.own.holds)(read.scope, &source.target, self)
        })
    }
}

/// A capture of wait counters, with what it recorded about whose they are.
struct RecordedRead<'a> {
    own: &'static WaitCounterEngine,
    snapshot: &'a StateSnapshotDescription,
    scope: Option<&'a EngineFact>,
}

impl CollectionDescription {
    /// `None` for a capture of anything else, and for an engine that saves no such counters.
    fn wait_counter_read(&self) -> Option<RecordedRead<'_>> {
        let own = WaitCounterEngine::of(&self.target.engine())?;
        let snapshot = self.observation.snapshot().filter(|snapshot| snapshot.dataset == own.dataset)?;
        Some(RecordedRead { own, snapshot, scope: self.recorded_scope() })
    }

    /// The counters of this capture, checked with the proof of whose they are.
    pub fn wait_counters(
        &self,
        observations: Vec<WaitCounterObservation>,
        read_complete: bool,
    ) -> Result<WaitCounterSnapshot> {
        let refused = || CollectionStop::InvalidPage.error();
        let read = self.wait_counter_read().ok_or_else(|| locate_error!(refused()))?;
        if read.scope.is_some_and(|scope| !scope.scope_partition_is_consistent(self, read.snapshot)) {
            return Err(locate_error!(refused()));
        }
        let counters = WaitCounterSnapshot {
            scope: read.scope.cloned().map(Box::new),
            context: Some(ObservationReadContext::Native { context: Box::new(self.snapshot_read_context()?) }),
            sources: read.snapshot.sources.clone(),
            observations,
            read_complete,
        };
        if checked_wait_counters(&counters, &self.target.engine()).is_none() {
            return Err(locate_error!(refused()));
        }
        Ok(counters)
    }
}

#[cfg(test)]
mod tests;
