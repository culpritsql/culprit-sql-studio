//! Bind Timescale scheduler points to the host's checked capture.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub use culprit_postgres_knowledge::timescale::jobs::evidence::{
    MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, MAX_TIMESCALE_JOB_LABEL_BYTES, MAX_TIMESCALE_JOB_OBSERVATIONS,
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_HISTORY_HOURS, TIMESCALE_JOB_RUNS_SOURCE,
    TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate, TimescaleInvalidation, TimescaleJobLastRun, TimescaleJobPoint,
    TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRun, TimescaleJobRunVisibility,
    TimescaleJobRunWindow, TimescaleJobState, TimescaleJobStatistics, TimescaleJobTimestamp,
    TimescaleJobViewCapability, TimescaleJobViewKind, TimescaleJobViewState, TimescaleJobsMetadata,
    TimescaleMaterialization, TimescaleMaterializationObjective, TimescaleRelationLabel, TimescaleReportedJobProcedure,
    TimescaleReportedJobState,
};
mod freshness;
pub use freshness::timescale_freshness_point;

fn timescale_row_point(row: &crate::Observation) -> Option<TimescaleJobPoint<'_>> {
    use crate::facts::{EngineFact, PostgresFact};
    if !row.is_valid() {
        return None;
    }
    let crate::ObservationBody::Engine(EngineFact::Postgres(fact)) = &row.body else { return None };
    match fact {
        PostgresFact::TimescaleJobState(point) => Some(TimescaleJobPoint::State(point)),
        PostgresFact::TimescaleJobRun(point) => Some(TimescaleJobPoint::Run(point)),
        PostgresFact::TimescaleContinuousAggregate(point) => Some(TimescaleJobPoint::Aggregate(point)),
        _ => None,
    }
}

pub(crate) fn timescale_metadata_accepts(
    metadata: &TimescaleJobsMetadata,
    snapshot: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    timescale_row_point(row).is_some_and(|point| {
        metadata.accepts(&snapshot.observed_from, &snapshot.observed_until, row.source.as_str(), point)
    })
}

pub(crate) fn timescale_metadata_matches_snapshot(
    metadata: &TimescaleJobsMetadata,
    snapshot: &StateSnapshotDescription,
) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Jobs
        && metadata.matches_population(&snapshot.observed_from, snapshot.records, &snapshot.sources)
}

pub(crate) fn timescale_metadata_matches_source(
    metadata: &TimescaleJobsMetadata,
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
) -> bool {
    timescale_metadata_matches_snapshot(metadata, snapshot)
        && source.source == TIMESCALE_JOBS_SOURCE
        && source.target.engine() == crate::engine_ids::POSTGRES
        && source.target.database().is_some()
        && source.partition.is_valid_for(&source.target)
        && matches!(source.partition, SourcePartition::Target)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = crate::engines::postgres::ID)]
pub struct TimescaleJobsSnapshot {
    pub context: NativeReadContext,
    pub metadata: TimescaleJobsMetadata,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<crate::Observation>,
}
impl TimescaleJobsSnapshot {
    pub fn from_source(source: &CollectionDescription, observations: Vec<crate::Observation>) -> Result<Self> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
        } = &source.observation
        else {
            return Err(crate::locate_error!(invalid()));
        };
        if !timescale_metadata_matches_source(metadata, source, snapshot) {
            return Err(crate::locate_error!(invalid()));
        }
        let value = Self {
            context: NativeReadContext {
                target: source.target.clone(),
                partition: source.partition.clone(),
                observed_from: snapshot.observed_from.clone(),
                observed_until: snapshot.observed_until.clone(),
                database_writable: metadata.database_writable,
            },
            metadata: metadata.as_ref().clone(),
            sources: snapshot.sources.clone(),
            observations,
        };
        value.is_valid_read(false).then_some(value).ok_or_else(|| crate::locate_error!(invalid()))
    }
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        if self.sources.len() != 3
            || self.sources.iter().any(|source| source.records as usize > MAX_TIMESCALE_JOB_OBSERVATIONS)
        {
            return false;
        }
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::Jobs,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: self.sources.iter().map(|source| source.records).sum(),
            sources: self.sources.clone(),
        };
        let source = CollectionDescription {
            target: self.context.target.clone(),
            partition: self.context.partition.clone(),
            source: TIMESCALE_JOBS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                snapshot.clone(),
                crate::facts::PostgresFact::TimescaleJobsScope { metadata: Box::new(self.metadata.clone()) },
            ),
        };
        if !self.context.is_valid()
            || self.context.database_writable != self.metadata.database_writable
            || !timescale_metadata_matches_source(&self.metadata, &source, &snapshot)
            || self.observations.len() > MAX_TIMESCALE_JOB_OBSERVATIONS
            || u64::from(snapshot.records) > MAX_TIMESCALE_JOB_OBSERVATIONS as u64
        {
            return false;
        }
        let mut counts: BTreeMap<_, _> =
            self.sources.iter().map(|source| (source.source.as_str(), (source, 0usize))).collect();
        let mut keys = BTreeSet::new();
        for row in &self.observations {
            let Some((coverage, count)) = counts.get_mut(row.source.as_str()) else {
                return false;
            };
            if !row.is_valid()
                || !self.accepts(row)
                || !keys.insert((&row.source, &row.key))
                || !matches!(coverage.state, crate::SourceState::Collected | crate::SourceState::Partial)
            {
                return false;
            }
            *count += 1;
        }
        counts.values().all(|(source, count)| {
            *count <= source.records as usize && (!read_complete || *count == source.records as usize)
        })
    }
    pub fn accepts(&self, row: &crate::Observation) -> bool {
        timescale_row_point(row).is_some_and(|point| {
            self.metadata.accepts(&self.context.observed_from, &self.context.observed_until, row.source.as_str(), point)
        })
    }
}

#[cfg(test)]
mod tests;
