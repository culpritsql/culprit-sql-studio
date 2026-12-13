//! Bind Timescale scheduler points to the host's checked capture.
use super::invalid;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use culprit_model::error::Result;
use culprit_postgres_knowledge::timescale::jobs::evidence::{TimescaleOriginal, TimescaleOriginalSource};
use culprit_protocol::NativeReadContext;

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

impl CollectionDescription {
    pub(crate) fn timescale_original(&self) -> Option<TimescaleOriginal<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
        } = &self.observation
        else {
            return None;
        };
        scheduler_original(metadata, self, snapshot)
    }
}

fn timescale_row_point(row: &crate::Observation) -> Option<TimescaleJobPoint<'_>> {
    if !row.is_valid() {
        return None;
    }
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(fact)) = &row.body else { return None };
    fact.as_scheduler_point()
}

impl culprit_postgres_knowledge::redact::SharedSchedulerRow for crate::Observation {
    fn redact_scheduler_row(&mut self, lookup: &culprit_model::StampLookup<'_>) -> Result<()> {
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(fact)) = &mut self.body else {
            return Err(culprit_model::error_detail::CollectionStop::InvalidPage.error());
        };
        self.key = fact.redact_scheduler_point(lookup)?;
        Ok(())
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
    scheduler_original(metadata, source, snapshot).is_some()
}

fn scheduler_original<'a>(
    metadata: &'a TimescaleJobsMetadata,
    source: &'a CollectionDescription,
    snapshot: &'a StateSnapshotDescription,
) -> Option<TimescaleOriginal<'a>> {
    if snapshot.dataset != SnapshotDataset::Jobs || !snapshot.is_valid() {
        return None;
    }
    metadata.original(TimescaleOriginalSource {
        source: &source.source,
        target: &source.target,
        partition: &source.partition,
        observed_from: &snapshot.observed_from,
        observed_until: &snapshot.observed_until,
        records: snapshot.records,
        coverage: &snapshot.sources,
    })
}

pub type TimescaleJobsSnapshot =
    culprit_postgres_knowledge::timescale::jobs::evidence::TimescaleJobsSnapshot<crate::Observation>;

impl culprit_postgres_knowledge::timescale::jobs::evidence::SchedulerRow for crate::Observation {
    fn scheduler_point(&self) -> Option<(&str, &str, TimescaleJobPoint<'_>)> {
        Some((self.source.as_str(), self.key.as_str(), timescale_row_point(self)?))
    }
}

pub fn timescale_jobs_from_source(
    source: &CollectionDescription,
    observations: Vec<crate::Observation>,
) -> Result<TimescaleJobsSnapshot> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !timescale_metadata_matches_source(metadata, source, snapshot) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let value = TimescaleJobsSnapshot {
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
    value.is_valid_read(false).then_some(value).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

#[cfg(test)]
mod tests;
