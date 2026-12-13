//! Bind the native statement and plan definitions to their analytical fields.
use super::cell;
use culprit_evidence::analytical::schema::{ProjectedRow, definitions};
use culprit_model::{Result, plan::DefinitionPayload};
use culprit_protocol::query_definitions::{PlanDefinition, QueryDefinition};
use serde_json::{Value, json};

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
