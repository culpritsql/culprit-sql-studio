//! Native statement identity, database ownership and provenance shared by cache projections.
pub mod acquisition_frame;
pub mod details;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod statement;
use crate::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};
use crate::row::{NativeRow, RowError, integer, invalid_data, optional_boolean, optional_count, optional_text, text};
use culprit_model::dialect::GrammarProfile;
use culprit_model::{Counter, Result, workload::StatementOrigin};
use culprit_protocol::CollectionStop;
pub use details::read as details;
pub use details::{selectors_per_read as detail_selectors_per_read, sql as detail_sql};
pub use statement::native_statement_from_prefix;

pub fn relation() -> &'static str {
    "FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_plan_attributes(qs.plan_handle) pa OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) st"
}
// Plan attributes are sql_variant. The optimizer may compare values before filtering by attribute name,
// including app_domain values too large for int. Convert only the known database ID.
pub const DATABASE_PREDICATE: &str = "pa.attribute='dbid' AND pa.value=CONVERT(sql_variant,DB_ID())";
pub fn context_columns() -> String {
    context_columns_from("qs", "st", "pa.value")
}
pub fn context_columns_from(cache: &str, text: &str, database: &str) -> String {
    context_columns_with_hash(cache, text, database, true)
}
pub fn context_columns_without_hash_from(cache: &str, text: &str, database: &str) -> String {
    context_columns_with_hash(cache, text, database, false)
}
/// What [`text_in`] reads of a selected request. Its finished runs are asked for on their own. Both selected request routes
/// observe the actual native edition in the same payload batch. No query-history row or historical SQL-handle join supplies
/// this provenance.
pub fn selected_text_columns(text: &str, database: &str) -> String {
    text_columns(text, database, "", crate::statement_origin::BOXED_CACHE_CLOUD_INTERNAL)
}
fn context_columns_with_hash(cache: &str, text: &str, database: &str, include_hash: bool) -> String {
    let hash =
        if include_hash { format!("CONVERT(varchar(18),{cache}.query_hash,1) AS query_hash,") } else { String::new() };
    format!(
        "{cache}.plan_handle,{cache}.sql_handle,{cache}.statement_start_offset,{cache}.statement_end_offset,\n \
         CONVERT(varchar(40),{cache}.creation_time,126) AS creation_time,{cache}.plan_generation_num,\n {}",
        text_columns(text, database, &hash, "CAST(NULL AS int)")
    )
}
fn text_columns(text: &str, database: &str, hash: &str, cloud_internal: &str) -> String {
    format!(
        r#"CAST({database} AS int) AS database_id,{hash}
 CAST(DATALENGTH({text}.text) AS bigint) AS source_text_bytes,
 CASE WHEN {text}.text IS NULL THEN NULL WHEN DATALENGTH({text}.text)<={prefix_bytes} THEN 1 ELSE 0 END AS text_complete,
 SUBSTRING({text}.text,1,{prefix_chars}) AS text_prefix,
 CASE WHEN {text}.dbid=DB_ID() THEN CONVERT(int,OBJECTPROPERTYEX({text}.objectid,N'IsMSShipped')) ELSE NULL END AS engine_internal,
 {cloud_internal} AS cloud_internal"#,
        prefix_chars = crate::statement_origin::PROVENANCE_PREFIX_CHARACTERS,
        prefix_bytes = crate::statement_origin::PROVENANCE_PREFIX_CHARACTERS * 2
    )
}
pub fn statement_expression(cache: &str, text_expression: &str) -> String {
    format!(
        "SUBSTRING({text_expression},{cache}.statement_start_offset/2+1,(CASE {cache}.statement_end_offset WHEN -1 THEN DATALENGTH({text_expression}) ELSE {cache}.statement_end_offset END-{cache}.statement_start_offset)/2+1)"
    )
}
pub fn statement_plan_relation(cache: &str, plan: &str) -> String {
    format!(
        "OUTER APPLY sys.dm_exec_text_query_plan({cache}.plan_handle,{cache}.statement_start_offset,{cache}.statement_end_offset) {plan}"
    )
}

/// Select the bounded native statement set before optional plan payload functions are requested.
pub fn selected_statements(selected: bool) -> String {
    let mut sql = format!(
        "SELECT TOP (@P1) qs.plan_handle,qs.sql_handle,qs.statement_start_offset,qs.statement_end_offset,qs.creation_time,qs.plan_generation_num,qs.query_hash,qs.query_plan_hash,qs.execution_count,qs.last_execution_time,CAST(pa.value AS int) AS compilation_database_id,st.text,st.dbid,st.objectid,st.number,st.encrypted {} WHERE {}",
        relation(),
        // The database of a statement that somebody asks for stands in the question.
        if selected {
            "pa.attribute='dbid' AND pa.value=CONVERT(sql_variant,CONVERT(int,@P6))"
        } else {
            DATABASE_PREDICATE
        }
    );
    if selected {
        // Known native handle/offset tokens only. Keep creation/generation in the returned original so a
        // different incarnation remains an explicit answer gap instead of being filtered into absence.
        sql.push_str(" AND qs.plan_handle=CONVERT(varbinary(64),@P2,1) AND qs.sql_handle=CONVERT(varbinary(64),@P3,1) AND qs.statement_start_offset=@P4 AND qs.statement_end_offset=@P5");
    }
    sql
}
pub fn context(row: &NativeRow) -> Result<CachedStatementContext, RowError> {
    context_in(row, &culprit_mssql_portable::GRAMMAR)
}

pub fn context_in(row: &NativeRow, grammar: &GrammarProfile) -> Result<CachedStatementContext, RowError> {
    text_in(row, grammar)?.with_runs(row)
}

/// What the text of a cached statement says about it. Its finished runs are in another view of SQL Server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedText {
    pub database_id: u32,
    pub origin: StatementOrigin,
    monitoring_template_id: Option<String>,
    source_text_bytes: Option<Counter>,
    source_text_complete: bool,
}

pub fn text_in(row: &NativeRow, grammar: &GrammarProfile) -> Result<CachedText, RowError> {
    let prefix = optional_text(row, "text_prefix")?;
    let complete = optional_boolean(row, "text_complete")? == Some(true);
    let provenance = crate::statement_origin::read_prefix_in(row, prefix.as_deref(), complete, grammar);
    Ok(CachedText {
        database_id: crate::row::code(row, "database_id")?,
        origin: provenance.origin,
        monitoring_template_id: provenance.template_id,
        source_text_bytes: optional_count(row, "source_text_bytes")?,
        source_text_complete: complete,
    })
}

impl CachedText {
    /// `row` is about the finished runs of the statement with this text.
    pub fn with_runs(self, row: &NativeRow) -> Result<CachedStatementContext, RowError> {
        let value = CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: text(row, "plan_handle")?.into(),
                sql_handle: text(row, "sql_handle")?.into(),
                statement_start_bytes: crate::row::code(row, "statement_start_offset")?,
                statement_end_bytes: crate::row::code(row, "statement_end_offset")?,
                created_without_offset: crate::sql_time::native_time(&text(row, "creation_time")?)?,
                plan_generation: integer(row, "plan_generation_num")?.to_string(),
            },
            database_id: self.database_id,
            query_hash: optional_text(row, "query_hash")?,
            origin: self.origin,
            monitoring_template_id: self.monitoring_template_id,
            source_text_bytes: self.source_text_bytes,
            source_text_complete: self.source_text_complete,
        };
        if !value.is_valid() {
            return Err(invalid_data().into());
        }
        Ok(value)
    }
}

pub const MAX_HASH_SELECTORS: usize = 200;
pub fn valid_hash(hash: &str) -> bool {
    hash.strip_prefix("0x").is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}
/// Cast only bound parameters so the native binary(8) query_hash remains directly comparable.
pub fn hash_placeholders(first: usize, count: usize) -> String {
    (first..first + count).map(|index| format!("CONVERT(binary(8),@P{index})")).collect::<Vec<_>>().join(",")
}

pub fn bind_hashes<'a>(
    parameters: &mut Vec<crate::sql_parameter::SqlParameter>,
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
        parameters.push(crate::sql_parameter::SqlParameter::Binary8(value.to_be_bytes()));
    }
    Ok(())
}
