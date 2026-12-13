//! Native connection and session counters retain their source meaning, population and independent reset proof.

use crate::telemetry::*;
use culprit_model::error::Result;
#[cfg(test)]
use culprit_model::{MeasurementScope, time::ResetMarker};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::{CollectionTarget, ObservationReadContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

use culprit_protocol::connection_outcomes::ConnectionOutcomeRead;

use culprit_model::resources::{
    ConnectionOutcomeMetricKind, ConnectionOutcomeObservation, ConnectionOutcomeProfile, ConnectionOutcomeRate,
};

impl TryFrom<&crate::Observation> for ConnectionOutcomeObservation {
    type Error = culprit_model::error::Error;
    fn try_from(row: &crate::Observation) -> Result<Self> {
        let crate::ObservationBody::CounterSet(counters) = &row.body else { return Err(invalid()) };
        if !row.is_valid() {
            return Err(invalid());
        }
        Ok(Self { source: row.source.to_string(), counters: counters.as_ref().clone() })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ConnectionOutcomeSnapshot {
    /// The configured or source-owned namespace. It does not attribute server-wide counters to this database.
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    /// Preserve every original CounterSet row/count, including unrelated variables from the same native source.
    pub observations: Vec<ConnectionOutcomeObservation>,
}

impl ConnectionOutcomeSnapshot {
    pub fn from_source(source: &CollectionDescription, observations: Vec<crate::Observation>) -> Result<Self> {
        Self::from_source_for_owner(source, observations, source.target.engine())
    }

    pub fn from_source_in(
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        engine: culprit_model::ResolvedEngine,
    ) -> Result<Self> {
        let id = engine.id();
        if source.target.engine() != id {
            return Err(invalid());
        }
        Self::from_source_for_owner(source, observations, id.clone())
    }

    fn from_source_for_owner(
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        id: culprit_model::EngineId,
    ) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(invalid)?;
        if native.dataset != SnapshotDataset::Operational || !source.partition_is_consistent() {
            return Err(invalid());
        }
        let snapshot = Self {
            target: source.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) },
            sources: native.sources.clone(),
            observations: observations.iter().map(ConnectionOutcomeObservation::try_from).collect::<Result<_>>()?,
        };
        snapshot.is_valid_read_for_owner(false, id.clone()).then_some(snapshot).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_in(&self, engine: culprit_model::ResolvedEngine) -> bool {
        self.is_valid_read_in(true, engine)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.is_valid_read_for_owner(read_complete, self.target.engine())
    }

    pub fn is_valid_read_in(&self, read_complete: bool, engine: culprit_model::ResolvedEngine) -> bool {
        let id = engine.id();
        self.target.engine() == id && self.is_valid_read_for_owner(read_complete, id.clone())
    }

    pub(crate) fn originals(&self) -> ConnectionOutcomeRead<'_> {
        ConnectionOutcomeRead {
            target: &self.target,
            context: &self.context,
            sources: &self.sources,
            observations: &self.observations,
        }
    }
    fn is_valid_read_for_owner(&self, read_complete: bool, id: culprit_model::EngineId) -> bool {
        self.originals().is_valid(read_complete, |row| profile_for_owner(row, id.clone()))
    }
    pub fn profile(&self, row: &ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile> {
        profile_for_owner(row, self.target.engine())
    }

    pub fn profile_in(
        &self,
        row: &ConnectionOutcomeObservation,
        engine: culprit_model::ResolvedEngine,
    ) -> Option<ConnectionOutcomeProfile> {
        let id = engine.id();
        if self.target.engine() != id {
            return None;
        }
        profile_for_owner(row, id.clone())
    }

    /// One source-owned cumulative counter with a same-read native clock and explicit native reset. This is not a
    /// delta between snapshots; an identical reset time alone never establishes cross-member continuity.
    pub fn rate(&self, kind: ConnectionOutcomeMetricKind) -> Option<ConnectionOutcomeRate> {
        self.rates().remove(&kind)
    }

    pub fn rate_in(
        &self,
        kind: ConnectionOutcomeMetricKind,
        engine: culprit_model::ResolvedEngine,
    ) -> Option<ConnectionOutcomeRate> {
        self.rates_in(engine).remove(&kind)
    }

    /// Duplicate populations never select a first representative or pool their totals.
    pub fn rates(&self) -> BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate> {
        self.rates_for_owner(self.target.engine())
    }

    pub fn rates_in(
        &self,
        engine: culprit_model::ResolvedEngine,
    ) -> BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate> {
        let id = engine.id();
        if self.target.engine() != id {
            return BTreeMap::new();
        }
        self.rates_for_owner(id.clone())
    }

    fn rates_for_owner(
        &self,
        id: culprit_model::EngineId,
    ) -> BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate> {
        self.originals().rates(|row| profile_for_owner(row, id.clone()))
    }
}

fn profile_for_owner(
    row: &ConnectionOutcomeObservation,
    id: culprit_model::EngineId,
) -> Option<ConnectionOutcomeProfile> {
    crate::engines::native_spec_for_id(&id).connection_outcome_profile(&row.source, &row.counters)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
