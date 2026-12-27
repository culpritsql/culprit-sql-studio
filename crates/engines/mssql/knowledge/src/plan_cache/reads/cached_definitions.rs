//! Cache SQL and statement estimates share native identity, statement slicing and bounded payload decoding.
use crate::plan_cache::definitions::*;
use crate::plan_cache::reads::{cached_payload, cached_statements};
use crate::plan_capture::{DefinitionRead, PlanInputOrigin};
use crate::query_store::reads::payload::Payload;
use crate::row::{NativeRow, boolean, optional_text, text};
use culprit_model::Result;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::{CollectionBudget, CollectionStop};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod listed;

pub const RECORD_METADATA_BYTES: usize =
    16 * 1024 + MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES + MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES;
pub const JSON_BYTES_PER_UTF16_BYTE: usize = 3;
pub struct Limits {
    pub sql: usize,
    pub plan: usize,
}
impl Limits {
    pub fn from_budget(budget: &CollectionBudget) -> Result<Self> {
        let allowance = (budget.page_bytes as usize)
            .checked_sub(RECORD_METADATA_BYTES)
            .ok_or_else(|| CollectionStop::ByteLimit.error())?
            / JSON_BYTES_PER_UTF16_BYTE;
        let sql = (budget.max_sql_bytes as usize).min(allowance / 2);
        let plan = (budget.max_plan_bytes as usize).min(allowance - sql);
        if sql == 0 || plan == 0 {
            return Err(CollectionStop::ByteLimit.error());
        }
        Ok(Self { sql, plan })
    }
}
/// A statement whose module or table is being changed right now lacks only what the change keeps back. A plan that the
/// server can't tie to this text keeps its counters and its text, and nothing that was read from both.
pub fn original(
    row: &NativeRow,
    limits: &Limits,
    origin: Option<PlanInputOrigin<'_>>,
    engine: culprit_model::Engine,
) -> Result<DefinitionRead<MssqlCachedDefinition>> {
    let context = cached_statements::context_in(row, engine.grammar())?;
    let its_own_plan = context.identity.has_plan_handle()
        && context.identity.has_sql_handle()
        && optional_text(row, "plan_sql_handle")?.as_deref() == Some(&text(row, "sql_handle")?);
    let (mut module_parameters, mut current_type_schema) = (None, None);
    if its_own_plan {
        module_parameters = crate::plan_cache::reads::relational_inputs::parameters(row, &context)?;
        current_type_schema = crate::plan_cache::reads::relational_inputs::type_schema::decode(
            row,
            &context,
            module_parameters.as_ref(),
        )?;
    }
    let read = |bytes, value, maximum, unread: Option<PayloadUnavailable>| match unread {
        Some(reason) => Ok((Payload::Unavailable(reason), None)),
        None => cached_payload::read(row, bytes, value, maximum),
    };
    // Only the text says whether its module is encrypted. So without the text the plan is held back as well.
    let text_changing = boolean(row, "text_changing")?;
    let plan_changing = text_changing || boolean(row, "plan_changing")?;
    let being_changed = |changing: bool| changing.then_some(PayloadUnavailable::BeingChanged);
    let unread_plan = if its_own_plan { being_changed(plan_changing) } else { Some(PayloadUnavailable::NotCollected) };
    let (statement, statement_bytes) =
        read("statement_bytes", "statement_text", limits.sql, being_changed(text_changing))?;
    let (plan, plan_bytes) = read("plan_bytes", "query_plan", limits.plan, unread_plan)?;
    let evidence = origin.and_then(|origin| {
        plan.text().and_then(|xml| {
            crate::plan_capture::original_statement_evidence(
                xml,
                crate::plan_capture::CachedInputContext {
                    statement: &context,
                    module_parameters: module_parameters.as_ref(),
                    text: statement.text(),
                    origin,
                },
            )
        })
    });
    let definition = MssqlCachedDefinition {
        context,
        query_plan_hash: optional_text(row, "query_plan_hash")?,
        statement: cached_payload::from_raw(statement, statement_bytes, limits.sql, |raw| {
            DefinitionPayload::sql_with_grammar(raw, engine.grammar())
        })?,
        estimated_plan: cached_payload::from_raw(plan, plan_bytes, limits.plan, |raw| {
            crate::request_work::original::redact_showplan_payload_in(raw, engine.grammar())
        })?,
        module_parameters,
        current_type_schema,
        relational_input_proof: None,
    };
    if !definition.is_valid() {
        return Err(crate::row::invalid_data());
    }
    Ok(DefinitionRead { definition, evidence })
}

#[cfg(test)]
mod tests;
