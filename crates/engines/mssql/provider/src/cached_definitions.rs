//! Cache SQL and statement estimates share native identity, statement slicing and bounded payload decoding.
use crate::{cached_payload, cached_statements, read::optional_text, value::Rec};
#[cfg(test)]
use culprit_core::telemetry::*;
use culprit_model::{Result, plan::DefinitionPayload};
use culprit_mssql_knowledge::{
    plan_cache::definitions::*,
    plan_capture::{DefinitionRead, PlanInputOrigin},
};
use culprit_protocol::{CollectionBudget, CollectionStop};

const RECORD_METADATA_BYTES: usize =
    16 * 1024 + MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES + MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES;
const JSON_BYTES_PER_UTF16_BYTE: usize = 3;
pub(crate) struct Limits {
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
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn select_sql(limits: &Limits) -> String {
    select_projection(limits, cached_statements::acquisition_frame::Projection::Statement)
}
pub(crate) fn acquisition_sql(limits: &Limits) -> String {
    select_projection(limits, cached_statements::acquisition_frame::Projection::AcquisitionFrame)
}
fn select_projection(limits: &Limits, projection: cached_statements::acquisition_frame::Projection) -> String {
    let context = projection.context_columns("qs", "qs", "qs.compilation_database_id");
    let module = crate::relational_inputs::module_columns("qs");
    let current_types = crate::relational_inputs::type_schema::columns();
    let current_types_relation = crate::relational_inputs::type_schema::relation("qs");
    let selected = cached_statements::selected_statements();
    let statement = cached_statements::statement_expression("qs", "qs.text");
    let sql =
        cached_payload::columns("body.statement_text", "statement_bytes", "statement_text", &limits.sql.to_string());
    let plan = cached_payload::columns("qp.query_plan", "plan_bytes", "query_plan", &limits.plan.to_string());
    let plan_read = cached_statements::statement_plan_relation("qs", "qp");
    projection.batch(format!(
        r#"WITH selected AS ({selected})
SELECT {context},{module},{current_types},qs.encrypted,CONVERT(varchar(18),qs.query_plan_hash,1) AS query_plan_hash,{sql},{plan}
FROM selected qs OUTER APPLY(SELECT {statement} AS statement_text) body
{plan_read}
{current_types_relation}
OPTION(MAXDOP 1)"#
    ))
}
#[cfg(test)]
pub(crate) fn decode(
    row: &Rec,
    limits: &Limits,
    source: Option<&culprit_core::telemetry::CollectionDescription>,
) -> Result<MssqlCachedDefinition> {
    decode_in(row, limits, source, crate::conn::standalone_owner())
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn decode_in(
    row: &Rec,
    limits: &Limits,
    source: Option<&culprit_core::telemetry::CollectionDescription>,
    engine: culprit_model::ResolvedEngine,
) -> Result<MssqlCachedDefinition> {
    let read = original(row, limits, source.and_then(culprit_core::facts::mssql::cache_input_origin), engine)?;
    culprit_core::facts::mssql::bind_cached_definition(read, source)
}
pub(crate) fn original(
    row: &Rec,
    limits: &Limits,
    origin: Option<PlanInputOrigin<'_>>,
    engine: culprit_model::ResolvedEngine,
) -> Result<DefinitionRead<MssqlCachedDefinition>> {
    let context = cached_statements::context_in(row, engine.grammar())?;
    let module_parameters = crate::relational_inputs::parameters(row, &context)?;
    let current_type_schema = crate::relational_inputs::type_schema::decode(row, &context, module_parameters.as_ref())?;
    let (statement, statement_bytes) = cached_payload::read(row, "statement_bytes", "statement_text", limits.sql)?;
    let (plan, plan_bytes) = cached_payload::read(row, "plan_bytes", "query_plan", limits.plan)?;
    let evidence = origin.and_then(|origin| {
        plan.text().and_then(|xml| {
            culprit_mssql_knowledge::plan_capture::original_statement_evidence(
                xml,
                culprit_mssql_knowledge::plan_capture::CachedInputContext {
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
            culprit_mssql_knowledge::request_work::original::redact_showplan_payload_in(raw, engine.grammar())
        })?,
        module_parameters,
        current_type_schema,
        relational_input_proof: None,
    };
    Ok(DefinitionRead { definition, evidence })
}

#[cfg(test)]
pub(crate) mod tests;
