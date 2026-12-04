//! A complete native batch prefix can supply only its own UTF-16 statement slice, never a hash representative.
use super::statement_input::{BatchSlice, BatchSliceError};
use culprit_core::{
    Engine,
    telemetry::{CachedStatementContext, DefinitionPayload, PayloadUnavailable},
};

pub fn statement_from_prefix(context: &CachedStatementContext, prefix: Option<&str>) -> DefinitionPayload {
    match native_statement_from_prefix(context, prefix) {
        Ok(statement) => {
            let roster = culprit_core::builtin_roster();
            let owner = roster.require(&Engine::Mssql).expect("SQL Server is a built-in engine");
            DefinitionPayload::sql_with_grammar(&statement, owner.grammar())
        }
        Err(reason) => DefinitionPayload::Unavailable { reason },
    }
}

/// Select only the original complete UTF-16 batch slice; the caller owns native acquisition and privacy.
pub fn native_statement_from_prefix(
    context: &CachedStatementContext,
    prefix: Option<&str>,
) -> std::result::Result<String, PayloadUnavailable> {
    let unavailable = Err;
    if !context.identity.has_sql_handle() || !context.identity.has_plan_handle() {
        return unavailable(PayloadUnavailable::SourceUnavailable);
    }
    let Some(prefix) = prefix else {
        return unavailable(PayloadUnavailable::Missing);
    };
    batch_slice(context)?.statement(prefix).map_err(|error| match error {
        BatchSliceError::Empty => PayloadUnavailable::Missing,
        BatchSliceError::Invalid => PayloadUnavailable::SourceUnavailable,
    })
}

pub(super) fn batch_slice(context: &CachedStatementContext) -> Result<BatchSlice, PayloadUnavailable> {
    if !context.source_text_complete {
        return Err(PayloadUnavailable::NotCollected);
    }
    Ok(BatchSlice {
        source_bytes: context
            .source_text_bytes
            .as_deref()
            .and_then(|bytes| bytes.parse().ok())
            .ok_or(PayloadUnavailable::SourceUnavailable)?,
        start_bytes: context.identity.statement_start_bytes,
        end_bytes: context.identity.statement_end_bytes,
    })
}

#[cfg(test)]
mod tests;
