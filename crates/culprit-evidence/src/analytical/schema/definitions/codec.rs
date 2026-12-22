//! Read each definition from the same row and bounded payload inventory that publication supplies.
use super::{PlanDefinition, QueryDefinition};
use crate::analytical::{
    payloads::PayloadInventory,
    schema::{ProjectedRow, ReadCell, cell, decode_native},
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, plan::DefinitionPayload};
use culprit_protocol::{DecodedProjection as Decoded, query_definitions as native};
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

    /// The narrow columns used to select a version must identify the body the reader returns.
    fn verify(
        &self,
        state: ReadCell<'_>,
        sha256: ReadCell<'_>,
        redaction_version: ReadCell<'_>,
        reason: ReadCell<'_>,
    ) -> Result<()> {
        if state.value()? != &self.state
            || sha256.value()? != &self.sha256
            || redaction_version.value()? != &self.redaction_version
            || reason.value()? != &self.reason
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(())
    }
}

impl QueryDefinition {
    pub fn project(row: &native::QueryDefinition, output: &mut ProjectedRow) -> Result<()> {
        let payload = PayloadStatus::project(&row.sql)?;
        Self {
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

    pub fn decode(payloads: &PayloadInventory<'_>) -> Result<Decoded<native::QueryDefinition>> {
        let sql = match payloads.definition(native::QueryDefinition::PAYLOAD_POINTER)? {
            Decoded::Record(payload) => *payload,
            Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
        };
        let row = Self::read(payloads.values());
        PayloadStatus::project(&sql)?.verify(
            row.sql_payload_state,
            row.sql_payload_sha256,
            row.sql_redaction_version,
            row.sql_payload_unavailable_reason,
        )?;
        Ok(decode_native(json!({
            "id":row.definition_id.text()?,
            "identity":row.native_identity.value()?,
            "source_text_bytes":row.native_source_text_bytes.value()?,
            "sql":sql,
            "origin":row.statement_origin.value()?,
            "monitoring_template_id":row.monitoring_template_id.value()?,
            "context":row.compilation_context.value()?,
            "context_available":row.compilation_context_available.value()?,
            "variant_family":row.query_variant_family.value()?,
        })))
    }
}

impl PlanDefinition {
    pub fn project(row: &native::PlanDefinition, output: &mut ProjectedRow) -> Result<()> {
        let payload = PayloadStatus::project(&row.plan)?;
        Self {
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

    pub fn decode(payloads: &PayloadInventory<'_>) -> Result<Decoded<native::PlanDefinition>> {
        let plan = match payloads.definition(native::PlanDefinition::PAYLOAD_POINTER)? {
            Decoded::Record(payload) => *payload,
            Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
        };
        let row = Self::read(payloads.values());
        PayloadStatus::project(&plan)?.verify(
            row.plan_payload_state,
            row.plan_payload_sha256,
            row.plan_redaction_version,
            row.plan_payload_unavailable_reason,
        )?;
        Ok(decode_native(json!({
            "id":row.definition_id.text()?,
            "identity":row.native_identity.value()?,
            "source_text_bytes":row.native_source_text_bytes.value()?,
            "plan":plan,
            "query_definition_id": row.query_definition_id.value()?,
            "engine_version": row.engine_version.value()?,
            "native_properties":row.native_properties.value()?,
        })))
    }
}
