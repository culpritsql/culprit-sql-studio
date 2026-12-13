//! Native definition fields are bound to their authenticated payload inventory before deserialization.
use super::{EvidenceGapReason, Map, PayloadInventory, Result, TelemetryRecord, Value, json};
use culprit_evidence::analytical::schema::definitions::{PlanDefinition, QueryDefinition};
use culprit_protocol::DecodedProjection as Decoded;
use serde::de::DeserializeOwned;

pub(super) fn query(values: &Map<String, Value>, payloads: &PayloadInventory<'_>) -> Result<Decoded<TelemetryRecord>> {
    let sql = match payloads.definition("/record/data/sql")? {
        Decoded::Record(payload) => *payload,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    let row = QueryDefinition::read(values);
    Ok(native(
        json!({
            "id":row.definition_id.text()?,
            "identity":row.native_identity.value()?,
            "source_text_bytes":row.native_source_text_bytes.value()?,
            "sql":sql,
            "origin":row.statement_origin.value()?,
            "monitoring_template_id":row.monitoring_template_id.value()?,
            "context":row.compilation_context.value()?,
            "context_available":row.compilation_context_available.value()?,
            "variant_family":row.query_variant_family.value()?,
        }),
        TelemetryRecord::QueryDefinition,
    ))
}

pub(super) fn plan(values: &Map<String, Value>, payloads: &PayloadInventory<'_>) -> Result<Decoded<TelemetryRecord>> {
    let plan = match payloads.definition("/record/data/plan")? {
        Decoded::Record(payload) => *payload,
        Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
    };
    let row = PlanDefinition::read(values);
    Ok(native(
        json!({
            "id":row.definition_id.text()?,
            "identity":row.native_identity.value()?,
            "source_text_bytes":row.native_source_text_bytes.value()?,
            "plan":plan,
            "query_definition_id": row.query_definition_id.value()?,
            "engine_version": row.engine_version.value()?,
            "native_properties":row.native_properties.value()?,
        }),
        TelemetryRecord::PlanDefinition,
    ))
}

fn native<T: DeserializeOwned>(data: Value, bind: impl FnOnce(T) -> TelemetryRecord) -> Decoded<TelemetryRecord> {
    match serde_json::from_value(data) {
        Ok(value) => Decoded::Record(Box::new(bind(value))),
        Err(_) => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    }
}
