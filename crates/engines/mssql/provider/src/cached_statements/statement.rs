//! Adapt the one pure UTF-16 statement slicer to the provider's private native payload.
use crate::query_store::payload::Payload;
use culprit_model::plan::DefinitionPayload;
use culprit_mssql_knowledge::plan_cache::runtime::CachedStatementContext;

pub(crate) fn statement_from_prefix(context: &CachedStatementContext, prefix: Option<&str>) -> DefinitionPayload {
    culprit_mssql_knowledge::plan_capture::statement_from_prefix(context, prefix)
}

pub(crate) fn native_statement_from_prefix(context: &CachedStatementContext, prefix: Option<&str>) -> Payload {
    match culprit_mssql_knowledge::plan_capture::native_statement_from_prefix(context, prefix) {
        Ok(text) => Payload::Text(text),
        Err(reason) => Payload::Unavailable(reason),
    }
}
