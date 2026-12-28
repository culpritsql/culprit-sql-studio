//! Bind one original PostgreSQL scheduler read to the retained job stream.

use culprit_postgres_knowledge::timescale::jobs::evidence::{TIMESCALE_JOBS_SOURCE, TimescaleJobsSnapshot};

use culprit_core::telemetry::*;
use culprit_core::{Observation, read_adapter::FrozenObservation};
use culprit_model::error::Result;
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::timescale::jobs::acquisition::JobRead;
use culprit_protocol::CollectionStop;
pub fn bind_postgres_jobs(read: JobRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = bind_timescale_job_read(read, request.budget.total_bytes as usize)?;
    let description = CollectionDescription::of_read(
        captured.context.target,
        captured.context.partition,
        TIMESCALE_JOBS_SOURCE,
        SourceObservation::engine_snapshot(
            StateSnapshotDescription::of_rows(
                SnapshotDataset::Jobs,
                [captured.context.observed_from, captured.context.observed_until],
                captured.observations.len(),
                captured.sources,
            )?,
            PostgresFact::TimescaleJobsScope { metadata: Box::new(captured.metadata) },
        ),
    );
    let records = captured.observations.into_iter().map(TelemetryRecord::Operational).collect();
    FrozenObservation { description, records }.for_request(request)
}

pub(crate) fn bind_timescale_job_read(read: JobRead, byte_limit: usize) -> Result<TimescaleJobsSnapshot<Observation>> {
    use culprit_model::serialization::{JsonSizeError, json_size};
    use culprit_postgres_knowledge::timescale::jobs::{
        acquisition::JobValue,
        evidence::{TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE},
    };
    let observations = read
        .observations
        .into_iter()
        .map(|row| {
            let (key, value) = row.into_parts();
            let (source, fact) = match value {
                JobValue::State(point) => (TIMESCALE_JOBS_SOURCE, PostgresFact::TimescaleJobState(point)),
                JobValue::Run(point) => (TIMESCALE_JOB_RUNS_SOURCE, PostgresFact::TimescaleJobRun(point)),
                JobValue::Aggregate(point) => {
                    (TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, PostgresFact::TimescaleContinuousAggregate(point))
                }
            };
            Observation::engine_sample(source, key, fact.into())
        })
        .collect();
    let snapshot =
        TimescaleJobsSnapshot { observations, context: read.context, metadata: read.metadata, sources: read.sources };
    if !snapshot.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    json_size(&snapshot, byte_limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => CollectionStop::InvalidPage.error(),
    })?;
    Ok(snapshot)
}
