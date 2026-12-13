//! The target retains native qualifiers without interpreting a database engine's definition keys.
use super::*;

mod codec;
#[cfg(test)]
mod tests;

columns! {
    QueryDefinition {
        definition_id => "DefinitionId": required String,
        native_query_id => "NativeQueryId": required String,
        native_identity => "NativeIdentity": required JsonContainer,
        query_variant_family => "QueryVariantFamily": optional JsonContainer,
        statement_origin => "StatementOrigin": required String,
        monitoring_template_id => "MonitoringTemplateId": optional String,
        compilation_context => "CompilationContext": required JsonContainer,
        compilation_context_available => "CompilationContextAvailable": required Bool,
        native_source_text_bytes => "NativeSourceTextBytes": optional ExactCounter,
        sql_payload_state => "SqlPayloadState": required String,
        sql_payload_sha256 => "SqlPayloadSha256": optional String,
        sql_redaction_version => "SqlRedactionVersion": optional Long,
        sql_payload_unavailable_reason => "SqlPayloadUnavailableReason": optional String,
    }
}

columns! {
    PlanDefinition {
        definition_id => "DefinitionId": required String,
        native_plan_id => "NativePlanId": required String,
        native_query_id => "NativeQueryId": required String,
        native_identity => "NativeIdentity": required JsonContainer,
        query_definition_id => "QueryDefinitionId": optional String,
        engine_version => "EngineVersion": optional String,
        native_properties => "NativeProperties": required JsonContainer,
        native_source_text_bytes => "NativeSourceTextBytes": optional ExactCounter,
        plan_payload_state => "PlanPayloadState": required String,
        plan_payload_sha256 => "PlanPayloadSha256": optional String,
        plan_redaction_version => "PlanRedactionVersion": optional Long,
        plan_payload_unavailable_reason => "PlanPayloadUnavailableReason": optional String,
    }
}

pub fn queries(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritQueryDefinitionsV1", common.iter().chain(QueryDefinition::FIELDS).copied())
}
pub fn plans(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritPlanDefinitionsV1", common.iter().chain(PlanDefinition::FIELDS).copied())
}
