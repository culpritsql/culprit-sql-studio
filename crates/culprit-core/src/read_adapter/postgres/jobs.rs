//! Bind one original PostgreSQL scheduler read to the retained job stream.

use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE;

use crate::read_adapter::FrozenObservation;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::timescale::jobs::acquisition::JobRead;
pub fn bind_postgres_jobs(read: JobRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = crate::facts::postgres::bind_timescale_job_read(read, request.budget.total_bytes as usize)?;
    let description = CollectionDescription {
        target: captured.context.target,
        partition: captured.context.partition,
        source: TIMESCALE_JOBS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: captured.context.observed_from,
                observed_until: captured.context.observed_until,
                records: captured.observations.len() as u32,
                sources: captured.sources,
            },
            crate::facts::PostgresFact::TimescaleJobsScope { metadata: Box::new(captured.metadata) },
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }

    Ok(FrozenObservation {
        description,
        records: captured.observations.into_iter().map(TelemetryRecord::Operational).collect(),
    })
}
