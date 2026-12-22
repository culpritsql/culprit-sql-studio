//! Project from authenticated Rust records. Only opaque native details use the recovery wire.
#[cfg(test)]
mod activity;

use super::prepared;
use crate::telemetry::{
    CollectionDescription, NativeResourceReplicaRole, ResourceSampleRecord, SourceObservationEnvelope, TelemetryRecord,
};
use culprit_evidence::analytical::schema::{
    ProjectedRow,
    activity::Activity,
    cell,
    control::Connection,
    definitions::{PlanDefinition, QueryDefinition},
    derived,
    facts::{Deadlock, ObjectVersion},
    queries::{Runtime, Waits},
    samples::{Resource, Setting, WaitCounter},
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};

/// Project just the stream columns and payload inventory. Envelope receipts
/// are authenticated and supplied separately by the batch reader.
pub fn project_record(record: &TelemetryRecord, source: &CollectionDescription) -> Result<ProjectedRow> {
    let mut output = ProjectedRow::default();
    project_into(record, source, &mut output)?;
    Ok(output)
}

pub(crate) fn project_into(
    record: &TelemetryRecord,
    source: &CollectionDescription,
    output: &mut ProjectedRow,
) -> Result<()> {
    let mut native = prepared::PreparedNative::from_record(record, source)?;
    match record {
        TelemetryRecord::QueryRuntime(row) => Runtime::project(row, output),
        TelemetryRecord::QueryWaits(row) => Waits::project(row, output),
        TelemetryRecord::QueryDefinition(row) => QueryDefinition::project(row, output),
        TelemetryRecord::PlanDefinition(row) => PlanDefinition::project(row, output),
        TelemetryRecord::Setting(row) => Setting::from_observation(row)?.append_to(output),
        TelemetryRecord::WaitCounter(row) => WaitCounter::from_observation(row)?.append_to(output),
        TelemetryRecord::ResourceSample(row) => {
            let scope = source.target.measurement_scope();
            match row {
                ResourceSampleRecord::Portable(sample) => {
                    Resource::from_measurement(sample, scope, None::<&ResourceSampleRecord>)
                }
                ResourceSampleRecord::ManagedInstance(sample) => Resource::from_measurement(
                    &sample.analytical_measurement::<NativeResourceReplicaRole>(),
                    scope,
                    Some(row),
                ),
            }?
            .append_to(output)
        }
        TelemetryRecord::Activity(row) => Activity::project(row, &native.payloads, output),
        TelemetryRecord::Operational(row) => prepared::operational(&mut native, row, source, output),
        TelemetryRecord::Deadlock(row) => Deadlock::from_event(row)?.append_to(output),
        TelemetryRecord::Tuning(row) => native.fact(&row.source, &row.fact.key(), output),
        TelemetryRecord::Replication(row) => native.fact(&row.source, &row.fact.key(), output),
        TelemetryRecord::ObjectDefinition(row) => {
            native.fact(&row.source, &row.key, output)?;
            ObjectVersion { definition_version: cell(&row.version)? }.append_to(output)
        }
        TelemetryRecord::DerivedIncident(_)
        | TelemetryRecord::DerivedFinding(_)
        | TelemetryRecord::DerivedChange(_) => {
            let SourceObservationEnvelope::DerivedDiagnosis(description) = source.observation.envelope() else {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.row_preparation.derived_context"
                ));
            };
            match record {
                TelemetryRecord::DerivedIncident(row) => derived::project_incident(description, row, output),
                TelemetryRecord::DerivedFinding(row) => derived::project_finding(description, row, output),
                TelemetryRecord::DerivedChange(row) => derived::project_change(description, row, output),
                _ => unreachable!(),
            }
        }
        TelemetryRecord::CollectorConnection(row) => Connection::project(row, &source.target, output),
        TelemetryRecord::DiagnosticCheckpoint(_) => {
            Err(locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.projection.checkpoint"))
        }
    }?;
    native.payloads.append_to(output)
}
