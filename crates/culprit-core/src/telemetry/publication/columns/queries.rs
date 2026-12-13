//! Measurements and their identity remain distinct from the referenced definitions.
use super::cell;
use crate::telemetry::{PlanDefinition, QueryDefinition, RuntimeMeasurement};
use culprit_evidence::analytical::schema::{ProjectedRow, definitions, queries};
use culprit_model::{
    Result,
    plan::DefinitionPayload,
    runtime_measurement::{NativeMeasurementKey, RuntimeMetricUnit, WaitMeasurement},
};
use serde_json::{Value, json};

fn identity(key: &NativeMeasurementKey, output: &mut ProjectedRow) -> Result<()> {
    queries::StatementIdentity {
        native_row_id: cell(&key.native.id)?,
        native_dimensions: cell(&key.native.qualifiers)?,
        native_cohort: cell(&key.cohort)?,
        native_references: cell(&key.references)?,
        query_definition_id: cell(&key.references.query.as_ref().map(|reference| &reference.definition_id))?,
        plan_definition_id: cell(&key.references.plan.as_ref().map(|reference| &reference.definition_id))?,
    }
    .append_to(output)
}

pub(super) fn runtime(row: &RuntimeMeasurement, output: &mut ProjectedRow) -> Result<()> {
    identity(&row.key, output)?;
    queries::Runtime {
        executions: cell(&row.executions)?,
        metrics: cell(&row.metrics)?,
        page_server_reads: cell(&row.page_server_reads)?,
        first_execution_at: cell(&row.first_execution_at)?,
        last_execution_at: cell(&row.last_execution_at)?,
    }
    .append_to(output)
}

pub(super) fn waits(row: &WaitMeasurement, output: &mut ProjectedRow) -> Result<()> {
    identity(&row.key, output)?;
    queries::Waits {
        wait_category: cell(&row.category)?,
        time_unit: cell(unit_name(row.unit))?,
        total_wait: cell(&row.total)?,
        average_wait: cell(&row.average)?,
        minimum_wait: cell(&row.minimum)?,
        maximum_wait: cell(&row.maximum)?,
        last_wait: cell(&row.last)?,
        wait_standard_deviation: cell(&row.standard_deviation)?,
        wait_category_description: cell(&row.category_description)?,
        execution_outcome_description: cell(&row.outcome_description)?,
    }
    .append_to(output)
}

fn unit_name(unit: RuntimeMetricUnit) -> &'static str {
    match unit {
        RuntimeMetricUnit::Picoseconds => "picoseconds",
        RuntimeMetricUnit::Nanoseconds => "nanoseconds",
        RuntimeMetricUnit::Microseconds => "microseconds",
        RuntimeMetricUnit::Milliseconds => "milliseconds",
        RuntimeMetricUnit::Seconds => "seconds",
        RuntimeMetricUnit::Count => "count",
        RuntimeMetricUnit::Bytes => "bytes",
        RuntimeMetricUnit::Pages { .. } => "pages",
        RuntimeMetricUnit::Ratio => "ratio",
    }
}

struct PayloadStatus {
    state: Value,
    sha256: Value,
    redaction_version: Value,
    reason: Value,
}

impl PayloadStatus {
    fn project(payload: &DefinitionPayload) -> Result<Self> {
        Ok(match payload {
            DefinitionPayload::Available { sha256, redaction_version, .. } => Self {
                state: json!("available"),
                sha256: cell(sha256)?,
                redaction_version: cell(redaction_version)?,
                reason: Value::Null,
            },
            DefinitionPayload::Unavailable { reason } => Self {
                state: json!("unavailable"),
                sha256: Value::Null,
                redaction_version: Value::Null,
                reason: cell(reason)?,
            },
        })
    }
}

pub(super) fn query(row: &QueryDefinition, output: &mut ProjectedRow) -> Result<()> {
    let payload = PayloadStatus::project(&row.sql)?;
    definitions::QueryDefinition {
        definition_id: cell(&row.id)?,
        native_query_id: cell(&row.identity.query_id)?,
        native_identity: cell(&row.identity)?,
        query_variant_family: cell(&row.variant_family)?,
        statement_origin: cell(&row.origin)?,
        monitoring_template_id: cell(&row.monitoring_template_id)?,
        compilation_context: cell(&row.context)?,
        compilation_context_available: cell(&row.context_available)?,
        native_source_text_bytes: cell(&row.source_text_bytes)?,
        sql_payload_state: payload.state,
        sql_payload_sha256: payload.sha256,
        sql_redaction_version: payload.redaction_version,
        sql_payload_unavailable_reason: payload.reason,
    }
    .append_to(output)
}

pub(super) fn plan(row: &PlanDefinition, output: &mut ProjectedRow) -> Result<()> {
    let payload = PayloadStatus::project(&row.plan)?;
    definitions::PlanDefinition {
        definition_id: cell(&row.id)?,
        native_plan_id: cell(&row.identity.plan_id)?,
        native_query_id: cell(&row.identity.query.query_id)?,
        native_identity: cell(&row.identity)?,
        query_definition_id: cell(&row.query_definition_id)?,
        engine_version: cell(&row.engine_version)?,
        native_properties: cell(&row.native_properties)?,
        native_source_text_bytes: cell(&row.source_text_bytes)?,
        plan_payload_state: payload.state,
        plan_payload_sha256: payload.sha256,
        plan_redaction_version: payload.redaction_version,
        plan_payload_unavailable_reason: payload.reason,
    }
    .append_to(output)
}
