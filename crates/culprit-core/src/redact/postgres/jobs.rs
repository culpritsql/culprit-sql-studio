//! Sharing a scan withholds the read endpoint and owner label while keeping native point measurements intact.
use super::super::redact_read_context;
use crate::ObservationBody;
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::*;
use culprit_model::{SensitiveKind, StampLookup};
use culprit_postgres_knowledge::redact as pg_redact;

pub(crate) fn visit_timescale_jobs(read: &TimescaleJobsSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    crate::redact::visit::visit_read_context(&read.context, visit);
    for row in &read.observations {
        match &row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(point))) => {
                pg_redact::visit_timescale_job_state(point, visit);
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(point))) => {
                pg_redact::visit_timescale_job_run(point, visit);
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleContinuousAggregate(point))) => {
                pg_redact::visit_timescale_continuous_aggregate(point, visit);
            }
            _ => {}
        }
    }
}

pub(crate) fn redact_timescale_in_place(
    read: &mut TimescaleJobsSnapshot,
    read_complete: bool,
    lookup: &StampLookup<'_>,
) -> crate::Result<()> {
    if !read.is_valid_read(read_complete) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_read_context(&mut read.context, lookup);
    for row in &mut read.observations {
        match &mut row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(point))) => {
                row.key = pg_redact::redact_timescale_job_state(point, lookup)?;
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(point))) => {
                row.key = pg_redact::redact_timescale_job_run(point, lookup)?;
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleContinuousAggregate(point))) => {
                row.key = pg_redact::redact_timescale_continuous_aggregate(point, lookup)?;
            }
            _ => return Err(CollectionStop::InvalidPage.error()),
        }
    }
    read.is_valid_read(read_complete).then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
pub(crate) fn redact_timescale(
    mut read: Box<TimescaleJobsSnapshot>,
    read_complete: bool,
    lookup: &StampLookup<'_>,
) -> crate::Result<Box<TimescaleJobsSnapshot>> {
    redact_timescale_in_place(&mut read, read_complete, lookup)?;
    Ok(read)
}
