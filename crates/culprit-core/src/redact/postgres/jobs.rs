//! Sharing a scan withholds the read endpoint and owner label while keeping native point measurements intact.
use super::super::redact_read_context;
use crate::ObservationBody;
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::*;
use culprit_model::{SensitiveKind, StampLookup};

pub(crate) fn visit_timescale_jobs(read: &TimescaleJobsSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    crate::redact::visit::visit_read_context(&read.context, visit);
    for row in &read.observations {
        match &row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobState(point))) => {
                visit(SensitiveKind::LoginName, &point.owner);
                crate::redact::visit::visit_if_path(&point.procedure.schema, visit);
                crate::redact::visit::visit_if_path(&point.procedure.name, visit);
                if let Some(check) = &point.configuration_check {
                    crate::redact::visit::visit_if_path(&check.schema, visit);
                    crate::redact::visit::visit_if_path(&check.name, visit);
                }
                if let Some(object) = &point.hypertable {
                    crate::redact::visit::visit_if_path(&object.schema, visit);
                    crate::redact::visit::visit_if_path(&object.name, visit);
                }
                if let Some(statistics) = &point.statistics {
                    if let Some(TimescaleReportedJobState::Unknown { native }) = &statistics.reported_job_state {
                        visit(SensitiveKind::NativeState, native);
                    }
                    if let Some(TimescaleJobLastRun::Unknown { native }) = &statistics.last_run_status {
                        visit(SensitiveKind::NativeState, native);
                    }
                }
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(point))) => {
                if let Some(reported) = &point.procedure {
                    crate::redact::visit::visit_if_path(&reported.label.schema, visit);
                    crate::redact::visit::visit_if_path(&reported.label.name, visit);
                }
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleContinuousAggregate(point))) => {
                visit(SensitiveKind::LoginName, &point.owner);
                for relation in [&point.view, &point.source_hypertable, &point.materialization_hypertable] {
                    crate::redact::visit::visit_if_path(&relation.schema, visit);
                    crate::redact::visit::visit_if_path(&relation.name, visit);
                }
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
                point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
                procedure(&mut point.procedure, lookup);
                if let Some(check) = &mut point.configuration_check {
                    procedure(check, lookup);
                }
                if let Some(object) = &mut point.hypertable {
                    procedure(object, lookup);
                }
                if let Some(statistics) = &mut point.statistics {
                    if let Some(TimescaleReportedJobState::Unknown { native }) = &mut statistics.reported_job_state {
                        *native = lookup.mask(SensitiveKind::NativeState, native);
                    }
                    if let Some(TimescaleJobLastRun::Unknown { native }) = &mut statistics.last_run_status {
                        *native = lookup.mask(SensitiveKind::NativeState, native);
                    }
                }
                row.key = point.key()?;
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobRun(point))) => {
                if let Some(reported) = &mut point.procedure {
                    procedure(&mut reported.label, lookup);
                }
                row.key = point.key()?;
            }
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleContinuousAggregate(point))) => {
                point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
                for relation in [&mut point.view, &mut point.source_hypertable, &mut point.materialization_hypertable] {
                    relation.schema = lookup.mask_if_path(&relation.schema);
                    relation.name = lookup.mask_if_path(&relation.name);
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
    lookup: &StampLookup<'_>,
) -> crate::Result<Box<TimescaleJobsSnapshot>> {
    redact_timescale_in_place(&mut read, read_complete, lookup)?;
    Ok(read)
}

fn procedure(value: &mut TimescaleJobProcedure, lookup: &StampLookup<'_>) {
    value.schema = lookup.mask_if_path(&value.schema);
    value.name = lookup.mask_if_path(&value.name);
}
