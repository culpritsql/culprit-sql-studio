//! Native connection and session counters retain their source meaning, population and independent reset proof.

use crate::telemetry::*;
#[cfg(test)]
use culprit_model::MeasurementScope;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_model::{error::Result, time::ResetMarker};
use culprit_protocol::{CollectionTarget, ObservationReadContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

use culprit_protocol::connection_outcomes::{ConnectionOutcomeRead, MAX_CONNECTION_OUTCOME_ROWS};

use culprit_model::resources::{
    ConnectionOutcomeMetricKind, ConnectionOutcomeObservation, ConnectionOutcomeProfile, ConnectionOutcomeRate,
};

impl TryFrom<&crate::Observation> for ConnectionOutcomeObservation {
    type Error = culprit_model::error::Error;
    fn try_from(row: &crate::Observation) -> Result<Self> {
        let crate::ObservationBody::CounterSet(counters) = &row.body else { return Err(invalid()) };
        // This snapshot carries only the native counter coordinates. An
        // additional sample claim cannot be dropped during reconstruction.
        if !row.observed_sample().is_plain() || !row.is_valid() {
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
    pub fn from_source<'a>(
        source: &CollectionDescription,
        observations: impl IntoIterator<Item = &'a crate::Observation>,
    ) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(invalid)?;
        if native.dataset != SnapshotDataset::Operational || !source.partition_is_consistent() {
            return Err(invalid());
        }
        let snapshot = Self {
            target: source.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) },
            sources: native.sources.clone(),
            observations: observations
                .into_iter()
                // Keep one extra position so an oversized input is refused, never truncated.
                .take(MAX_CONNECTION_OUTCOME_ROWS + 1)
                .map(ConnectionOutcomeObservation::try_from)
                .collect::<Result<_>>()?,
        };
        snapshot.is_valid_read(false).then_some(snapshot).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.originals().is_valid(read_complete, profiles(self.target.engine()))
    }

    pub(crate) fn originals(&self) -> ConnectionOutcomeRead<'_> {
        ConnectionOutcomeRead {
            target: &self.target,
            context: &self.context,
            sources: &self.sources,
            observations: &self.observations,
        }
    }

    pub fn profile(&self, row: &ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile> {
        profiles(self.target.engine())(row)
    }

    /// One source-owned cumulative counter with a same-read native clock and explicit native reset. This is not a
    /// delta between snapshots; an identical reset time alone never establishes cross-member continuity.
    pub fn rate(&self, kind: ConnectionOutcomeMetricKind) -> Option<ConnectionOutcomeRate> {
        self.rates().remove(&kind)
    }

    pub fn rate_in(
        &self,
        kind: ConnectionOutcomeMetricKind,
        engine: culprit_model::Engine,
    ) -> Option<ConnectionOutcomeRate> {
        if self.target.engine() != engine.id() {
            return None;
        }
        self.rate(kind)
    }

    /// Whether this is a whole read of this engine whose counter names no reset. The engine's reader then found out by
    /// itself since when the total of the same row counts, and the total says so.
    pub fn is_undated(&self, kind: ConnectionOutcomeMetricKind, engine: culprit_model::Engine) -> bool {
        let owner = self.target.engine();
        let population = self.originals().population(false, profiles(owner.clone()), 1);
        let Some(population) = population.filter(|found| owner == engine.id() && found.mapped_rows == 1) else {
            return false;
        };
        let [(row, profile)] = population.rows.as_slice() else { return false };
        let metric = profile.metrics.iter().find(|metric| metric.kind == kind);
        let counter =
            metric.and_then(|metric| row.counters.counters.iter().find(|counter| counter.key == metric.native_key));
        profile.observed_at(&row.counters).is_some()
            && counter.is_some_and(|counter| matches!(counter.reset, ResetMarker::Unknown))
    }

    /// Duplicate populations never select a first representative or pool their totals.
    pub fn rates(&self) -> BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate> {
        self.originals().rates(profiles(self.target.engine()))
    }
}

/// Select the target's native profile only when the complete population has
/// passed structural admission, and reuse it across all rows of this read.
pub(crate) fn profiles(
    owner: culprit_model::EngineId,
) -> impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile> {
    let profile = std::cell::OnceCell::new();
    move |row| (*profile.get_or_init(|| crate::own_policies(&owner).connection_outcomes))?(&row.source, &row.counters)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
