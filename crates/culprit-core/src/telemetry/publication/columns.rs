//! Project from authenticated Rust records. Only opaque native details use the recovery wire.
mod activity;
mod derived;
mod queries;
mod samples;

use super::prepared;
use crate::telemetry::{CollectionDescription, CollectorConnectionObservation, TelemetryRecord};
use culprit_evidence::analytical::schema::{ProjectedRow, control, facts::ObjectVersion};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{CollectionStatus, CollectionTarget};
use serde::Serialize;
use serde_json::{Value, json};

pub(super) fn cell(value: &(impl Serialize + ?Sized)) -> Result<Value> {
    serde_json::to_value(value)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.cell"))
}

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
    let mut native = prepared::PreparedNative::from_record(record)?;
    match record {
        TelemetryRecord::QueryRuntime(row) => queries::runtime(row, output),
        TelemetryRecord::QueryWaits(row) => queries::waits(row, output),
        TelemetryRecord::QueryDefinition(row) => queries::query(row, output),
        TelemetryRecord::PlanDefinition(row) => queries::plan(row, output),
        TelemetryRecord::Setting(row) => samples::settings(row, output),
        TelemetryRecord::WaitCounter(row) => samples::counters(row, output),
        TelemetryRecord::ResourceSample(row) => samples::resources(row, &source.target, output),
        TelemetryRecord::Activity(row) => {
            let facts = native.document["record"]["data"].take();
            if !facts.is_object() {
                return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.activity"));
            }
            activity::project(row, facts, output)
        }
        TelemetryRecord::Operational(row) => prepared::operational(&mut native, row, output),
        TelemetryRecord::Deadlock(row) => prepared::deadlock(row, output),
        TelemetryRecord::Tuning(row) => prepared::fact(&native.document, &row.source, &row.fact.key(), output),
        TelemetryRecord::Replication(row) => prepared::fact(&native.document, &row.source, &row.fact.key(), output),
        TelemetryRecord::ObjectDefinition(row) => {
            prepared::fact(&native.document, &row.source, &row.key, output)?;
            ObjectVersion { definition_version: cell(&row.version)? }.append_to(output)
        }
        TelemetryRecord::DerivedIncident(_)
        | TelemetryRecord::DerivedFinding(_)
        | TelemetryRecord::DerivedChange(_) => derived::project(record, source, output),
        TelemetryRecord::CollectorConnection(row) => connection(row, &source.target, output),
        TelemetryRecord::DiagnosticCheckpoint(_) => {
            Err(locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.projection.checkpoint"))
        }
    }?;
    native.finish(output)
}

fn connection(
    row: &CollectorConnectionObservation,
    target: &CollectionTarget,
    output: &mut ProjectedRow,
) -> Result<()> {
    let CollectionTarget::ConfiguredConnection(connection) = target else {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.connection_target"));
    };
    let (status, stop) = match &row.original_status {
        Some(CollectionStatus::Complete) => (json!("complete"), Value::Null),
        Some(CollectionStatus::Incomplete(stop)) => (json!("incomplete"), cell(stop)?),
        None => (Value::Null, Value::Null),
    };
    control::Connection {
        connection_id: cell(&connection.id)?,
        route_revision: cell(&connection.route_revision)?,
        connection_name: cell(&connection.name)?,
        original_attempt: cell(&row.original)?,
        original_state: cell(&row.original_state)?,
        original_status: status,
        original_stop: stop,
        original_evidence: cell(&row.original_evidence)?,
        source_work: cell(&row.source_work)?,
        collector_outcome: cell(&row.collector_outcome)?,
        collector_started_at: cell(&row.collector_started_at)?,
        collector_finished_at: cell(&row.collector_finished_at)?,
        collector_elapsed_ms: cell(&row.collector_elapsed_ms)?,
        connection_outcome: cell(&row.connection_outcome())?,
        ordered_collector_clocks: cell(&row.ordered_collector_clocks())?,
        connection_phases: cell(&row.connections)?,
        original_source_queries: cell(&row.original_source_queries)?,
        native_target_link: cell(&row.native)?,
        details: cell(row)?,
    }
    .append_to(output)
}
