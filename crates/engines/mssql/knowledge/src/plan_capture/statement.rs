//! A complete native batch prefix can supply only its own UTF-16 statement slice, never a hash representative.

use crate::plan_cache::runtime::CachedStatementContext;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql_portable::GRAMMAR;
use culprit_mssql_portable::plan::{BatchSlice, BatchSliceError};

pub fn statement_from_prefix(context: &CachedStatementContext, prefix: Option<&str>) -> DefinitionPayload {
    match native_statement_from_prefix(context, prefix) {
        Ok(statement) => DefinitionPayload::sql_with_grammar(&statement, &GRAMMAR),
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
