//! Bind one original PostgreSQL scheduler read to the retained job stream.

use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE;

use culprit_core::read_adapter::FrozenObservation;
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_postgres_knowledge::timescale::jobs::acquisition::JobRead;
pub fn bind_postgres_jobs(read: JobRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let captured = culprit_core::facts::postgres::bind_timescale_job_read(read, request.budget.total_bytes as usize)?;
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
            culprit_core::facts::PostgresFact::TimescaleJobsScope { metadata: Box::new(captured.metadata) },
        ),
    );
    let records = captured.observations.into_iter().map(TelemetryRecord::Operational).collect();
    FrozenObservation { description, records }.for_request(request)
}
