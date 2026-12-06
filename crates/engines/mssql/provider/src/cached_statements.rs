//! Native statement identity, database ownership and provenance shared by cache projections.
pub(crate) mod acquisition_frame;
mod details;
mod statement;
use crate::{
    read::{integer, invalid_data, optional_boolean, optional_counter, optional_text, signed_integer, text},
    value::Rec,
};
use culprit_model::{Result, dialect::GrammarProfile};
use culprit_mssql_knowledge::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};
use culprit_protocol::CollectionStop;
pub(crate) use details::read as details;
#[cfg(test)]
pub(crate) use details::{selectors_per_read as detail_selectors_per_read, sql as detail_sql};
pub(crate) use statement::{native_statement_from_prefix, statement_from_prefix};

pub(crate) fn relation() -> &'static str {
    "FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_plan_attributes(qs.plan_handle) pa OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) st"
}
// Plan attributes are sql_variant. The optimizer may compare values before filtering by attribute name,
// including app_domain values too large for int. Convert only the known database ID.
pub(crate) const DATABASE_PREDICATE: &str = "pa.attribute='dbid' AND pa.value=CONVERT(sql_variant,DB_ID())";
pub(crate) fn context_columns() -> String {
    context_columns_from("qs", "st", "pa.value")
}
pub(crate) fn context_columns_from(cache: &str, text: &str, database: &str) -> String {
    context_columns_with_hash(cache, text, database, true, "CAST(NULL AS int)")
}
pub(crate) fn context_columns_without_hash_from(cache: &str, text: &str, database: &str) -> String {
    context_columns_with_hash(cache, text, database, false, "CAST(NULL AS int)")
}
/// Both selected request routes observe the actual native edition in the same payload batch.
/// No query-history row or historical SQL-handle join supplies this provenance.
pub(crate) fn selected_request_context_columns(cache: &str, text: &str, database: &str) -> String {
    context_columns_with_hash(cache, text, database, true, crate::statement_origin::BOXED_CACHE_CLOUD_INTERNAL)
}
fn context_columns_with_hash(
    cache: &str,
    text: &str,
    database: &str,
    include_hash: bool,
    cloud_internal: &str,
) -> String {
    let hash =
        if include_hash { format!("CONVERT(varchar(18),{cache}.query_hash,1) AS query_hash,") } else { String::new() };
    format!(
        r#"{cache}.plan_handle,{cache}.sql_handle,{cache}.statement_start_offset,{cache}.statement_end_offset,
 CONVERT(varchar(40),{cache}.creation_time,126) AS creation_time,{cache}.plan_generation_num,
 CAST({database} AS int) AS database_id,{hash}
 CAST(DATALENGTH({text}.text) AS bigint) AS source_text_bytes,
 CASE WHEN {text}.text IS NULL THEN NULL WHEN DATALENGTH({text}.text)<={prefix_bytes} THEN 1 ELSE 0 END AS text_complete,
 SUBSTRING({text}.text,1,{prefix_chars}) AS text_prefix,
 CASE WHEN {text}.dbid=DB_ID() THEN CONVERT(int,OBJECTPROPERTYEX({text}.objectid,N'IsMSShipped')) ELSE NULL END AS engine_internal,
 {cloud_internal} AS cloud_internal"#,
        prefix_chars = crate::statement_origin::PROVENANCE_PREFIX_CHARACTERS,
        prefix_bytes = crate::statement_origin::PROVENANCE_PREFIX_CHARACTERS * 2
    )
}
pub(crate) fn statement_expression(cache: &str, text_expression: &str) -> String {
    format!(
        "SUBSTRING({text_expression},{cache}.statement_start_offset/2+1,(CASE {cache}.statement_end_offset WHEN -1 THEN DATALENGTH({text_expression}) ELSE {cache}.statement_end_offset END-{cache}.statement_start_offset)/2+1)"
    )
}
pub(crate) fn statement_plan_relation(cache: &str, plan: &str) -> String {
    format!(
        "OUTER APPLY sys.dm_exec_text_query_plan({cache}.plan_handle,{cache}.statement_start_offset,{cache}.statement_end_offset) {plan}"
    )
}

/// Select the bounded native statement set before optional plan payload functions are requested.
pub(crate) fn selected_statements() -> String {
    selected_statements_for(false)
}
pub(crate) fn selected_statements_for(selected: bool) -> String {
    let mut sql = format!(
        "SELECT TOP (@P1) qs.plan_handle,qs.sql_handle,qs.statement_start_offset,qs.statement_end_offset,qs.creation_time,qs.plan_generation_num,qs.query_hash,qs.query_plan_hash,qs.execution_count,qs.last_execution_time,CAST(pa.value AS int) AS compilation_database_id,st.text,st.dbid,st.objectid,st.number,st.encrypted {} WHERE {}",
        relation(),
        DATABASE_PREDICATE
    );
    if selected {
        // Known native handle/offset tokens only. Keep creation/generation in the returned original so a
        // different incarnation remains an explicit answer gap instead of being filtered into absence.
        sql.push_str(" AND qs.plan_handle=CONVERT(varbinary(64),@P2,1) AND qs.sql_handle=CONVERT(varbinary(64),@P3,1) AND qs.statement_start_offset=@P4 AND qs.statement_end_offset=@P5");
    }
    sql
}
pub(crate) fn context(row: &Rec) -> Result<CachedStatementContext> {
    context_in(row, crate::conn::standalone_owner().grammar())
}

pub(crate) fn context_in(row: &Rec, grammar: &GrammarProfile) -> Result<CachedStatementContext> {
    let prefix = optional_text(row, "text_prefix")?;
    let complete = optional_boolean(row, "text_complete")? == Some(true);
    let provenance = crate::statement_origin::read_prefix_in(row, prefix.as_deref(), complete, grammar);
    let value = CachedStatementContext {
        identity: CachedStatementIdentity {
            plan_handle: text(row, "plan_handle")?,
            sql_handle: text(row, "sql_handle")?,
            statement_start_bytes: integer(row, "statement_start_offset")?.try_into().map_err(|_| invalid_data())?,
            statement_end_bytes: signed_integer(row, "statement_end_offset")?.try_into().map_err(|_| invalid_data())?,
            created_without_offset: crate::sql_time::native_time(&text(row, "creation_time")?)?,
            plan_generation: integer(row, "plan_generation_num")?.to_string(),
        },
        database_id: integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?,
        query_hash: optional_text(row, "query_hash")?,
        origin: provenance.origin,
        monitoring_template_id: provenance.template_id,
        source_text_bytes: optional_counter(row, "source_text_bytes")?,
        source_text_complete: complete,
    };
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}

pub(crate) const MAX_HASH_SELECTORS: usize = 200;
pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.strip_prefix("0x").is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}
/// Cast only bound parameters so the native binary(8) query_hash remains directly comparable.
pub(crate) fn hash_placeholders(first: usize, count: usize) -> String {
    (first..first + count).map(|index| format!("CONVERT(binary(8),@P{index})")).collect::<Vec<_>>().join(",")
}

pub(crate) fn bind_hashes<'a>(
    parameters: &mut Vec<crate::read::Parameter>,
    hashes: impl ExactSizeIterator<Item = &'a str>,
) -> Result<()> {
    if hashes.len() > MAX_HASH_SELECTORS {
        return Err(CollectionStop::RowLimit.error());
    }
    for hash in hashes {
        if !valid_hash(hash) {
            return Err(invalid_data());
        }
        let value = u64::from_str_radix(&hash[2..], 16).map_err(|_| invalid_data())?;
        parameters.push(crate::read::Parameter::Binary8(value.to_be_bytes()));
    }
    Ok(())
}
