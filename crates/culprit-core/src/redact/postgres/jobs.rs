//! Sharing a scan withholds the read endpoint and owner label while keeping native point measurements intact.
use super::super::{opaque, redact_read_context, shareable_name};
use crate::ObservationBody;
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::*;

pub(crate) fn redact_timescale_in_place(read: &mut TimescaleJobsSnapshot, read_complete: bool) -> crate::Result<()> {
    if !read.is_valid_read(read_complete) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_read_context(&mut read.context);
    for row in &mut read.observations {
        match &mut row.body {
            ObservationBody::EngineId(EngineFact::Postgres(PostgresFact::TimescaleJobState(point))) => {
                point.owner = opaque(&point.owner);
                procedure(&mut point.procedure);
                if let Some(check) = &mut point.configuration_check {
                    procedure(check);
                }
                if let Some(object) = &mut point.hypertable {
                    procedure(object);
                }
                if let Some(statistics) = &mut point.statistics {
                    if let Some(TimescaleReportedJobState::Unknown { native }) = &mut statistics.reported_job_state {
                        *native = opaque(native);
                    }
                    if let Some(TimescaleJobLastRun::Unknown { native }) = &mut statistics.last_run_status {
                        *native = opaque(native);
                    }
                }
                row.key = point.key()?;
            }
            ObservationBody::EngineId(EngineFact::Postgres(PostgresFact::TimescaleJobRun(point))) => {
                if let Some(reported) = &mut point.procedure {
                    procedure(&mut reported.label);
                }
                row.key = point.key()?;
            }
            ObservationBody::EngineId(EngineFact::Postgres(PostgresFact::TimescaleContinuousAggregate(point))) => {
                point.owner = opaque(&point.owner);
                for relation in [&mut point.view, &mut point.source_hypertable, &mut point.materialization_hypertable] {
                    relation.schema = shareable_name(&relation.schema);
                    relation.name = shareable_name(&relation.name);
                }
                row.key = point.key()?;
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
) -> crate::Result<Box<TimescaleJobsSnapshot>> {
    redact_timescale_in_place(&mut read, read_complete)?;
    Ok(read)
}

fn procedure(value: &mut TimescaleJobProcedure) {
    value.schema = shareable_name(&value.schema);
    value.name = shareable_name(&value.name);
}
