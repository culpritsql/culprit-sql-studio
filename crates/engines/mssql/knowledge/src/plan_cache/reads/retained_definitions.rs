//! All-cache last-known plans reuse the interactive retained reader's projection, decoding and setting semantics.
use crate::plan_cache::definitions::*;
use crate::plan_cache::reads::actual::{Availability, retained};
use crate::plan_cache::reads::{actual, cached_payload, cached_statements};
use crate::plan_capture::{DefinitionRead, PlanInputOrigin};
use crate::row::NativeRow;
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::{CollectionBudget, CollectionStop};

pub const RECORD_METADATA_BYTES: usize = 16 * 1024
    + MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES
    + MAX_MSSQL_PARAMETER_CONTEXT_BYTES
    + MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES;
pub const JSON_BYTES_PER_UTF16_BYTE: usize = 3;
pub struct Layout {
    pub maximum_bytes: usize,
    pub maximum_statement_bytes: usize,
    pub database_setting: Option<bool>,
}
pub async fn layout(reader: &mut impl SqlServerSession, budget: &CollectionBudget) -> Result<Option<Layout>> {
    let allowance = (budget.page_bytes as usize)
        .checked_sub(RECORD_METADATA_BYTES)
        .ok_or_else(|| CollectionStop::ByteLimit.error())?
        / JSON_BYTES_PER_UTF16_BYTE;
    let maximum_statement_bytes = (budget.max_sql_bytes as usize).min(retained::MAX_STATEMENT_BYTES);
    let maximum_bytes =
        allowance.checked_sub(maximum_statement_bytes).ok_or_else(|| CollectionStop::ByteLimit.error())?;
    let maximum_bytes = maximum_bytes.min(budget.max_plan_bytes as usize);
    if maximum_bytes == 0 {
        return Err(CollectionStop::ByteLimit.error());
    }
    match actual::Layout::read(reader).await?.last_actual {
        Availability::Absent => return Ok(None),
        Availability::Hidden => return Err(crate::catalog::visibility::unavailable()),
        Availability::Available => {}
    }
    Ok(Some(Layout { maximum_bytes, maximum_statement_bytes, database_setting: retained::setting(reader).await? }))
}

pub fn acquisition_sql_for(layout: &Layout, selected: bool) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::AcquisitionFrame, selected)
}
pub fn select_projection(
    layout: &Layout,
    frame: cached_statements::acquisition_frame::Projection,
    selection: bool,
) -> String {
    let selected = cached_statements::selected_statements_for(selection);
    let context = frame.context_columns("qs", "qs", "qs.compilation_database_id");
    let projection = retained::projection(context, "qs", "qs.encrypted", &layout.maximum_bytes.to_string());
    let current_types_relation = crate::plan_cache::reads::relational_inputs::type_schema::relation("qs");
    frame.batch(format!(
        "WITH selected AS ({selected}) SELECT {projection} FROM selected qs OUTER APPLY sys.dm_exec_query_plan_stats(qs.plan_handle) ps {current_types_relation} OPTION(MAXDOP 1)"
    ))
}
pub fn original(
    row: &NativeRow,
    layout: &Layout,
    origin: Option<PlanInputOrigin<'_>>,
    engine: culprit_model::ResolvedEngine,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    #[cfg(test)]
    let source_qualified = match &origin {
        Some(PlanInputOrigin::OriginalCapture { partition, .. }) => Some(partition.is_qualified()),
        Some(PlanInputOrigin::OriginalNative { read: Some(read) }) => Some(read.partition.is_qualified()),
        _ => None,
    };
    let native = retained::decode(row, layout.maximum_bytes, layout.maximum_statement_bytes).inspect_err(|_error| {
        #[cfg(test)]
        diagnostics::report("native", row, source_qualified, _error);
    })?;
    let evidence = origin.and_then(|origin| {
        native.payload.text().and_then(|xml| {
            crate::plan_capture::original_statement_evidence(
                xml,
                crate::plan_capture::CachedInputContext {
                    statement: &native.context,
                    module_parameters: native.module_parameters.as_ref(),
                    text: native.statement.text(),
                    origin,
                },
            )
        })
    });
    let measured = native.context.identity.has_plan_handle();
    let definition = MssqlRetainedPlanDefinition {
        context: native.context,
        statement_executions: measured.then_some(native.executions),
        last_start_without_offset: native.last_start_without_offset,
        database_last_query_plan_stats: layout.database_setting,
        statement: cached_payload::from_raw(
            native.statement,
            native.statement_utf16_bytes,
            layout.maximum_statement_bytes,
            |raw| DefinitionPayload::sql_with_grammar(raw, engine.grammar()),
        )
        .inspect_err(|_error| {
            #[cfg(test)]
            diagnostics::report("statement-payload", row, source_qualified, _error);
        })?,
        module_parameters: native.module_parameters,
        current_type_schema: native.current_type_schema,
        relational_input_proof: None,
        parameter_context_proof: None,
        batch_plan: cached_payload::from_raw(native.payload, native.source_utf16_bytes, layout.maximum_bytes, |raw| {
            crate::request_work::original::redact_showplan_payload_in(raw, engine.grammar())
        })
        .inspect_err(|_error| {
            #[cfg(test)]
            diagnostics::report("plan-payload", row, source_qualified, _error);
        })?,
    };
    if !definition.is_valid() {
        return Err(crate::row::invalid_data());
    }
    Ok(DefinitionRead { definition, evidence })
}
