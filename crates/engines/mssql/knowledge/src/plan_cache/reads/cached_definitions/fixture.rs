use crate::plan_cache::definitions::MssqlCachedDefinition;
use crate::plan_cache::reads::cached_definitions::{Limits, original};
use crate::plan_capture::PlanInputOrigin;
use crate::row::{NativeRow, Val};
use culprit_model::Result;

pub const XML: &str = "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"SELECT 'private-value'\" /></Statements></Batch></BatchSequence></ShowPlanXML>";

pub fn row() -> NativeRow {
    let sql = "SELECT 'private-value' AS canary";
    let mut fields = crate::plan_cache::reads::grants::fixture::row()
        .columns()
        .map(|(name, value)| (name.to_owned(), value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("statement_bytes".into(), Val::Int(sql.encode_utf16().count() as i64 * 2)),
        ("statement_text".into(), Val::Text(sql.into())),
        ("plan_bytes".into(), Val::Int(XML.encode_utf16().count() as i64 * 2)),
        ("query_plan".into(), Val::Text(XML.into())),
        ("encrypted".into(), Val::Bool(false)),
        ("text_changing".into(), Val::Int(0)),
        ("plan_changing".into(), Val::Int(0)),
        ("plan_sql_handle".into(), Val::Text(crate::row::hex(&[2; 64]))),
        ("module_database_id".into(), Val::Null),
        ("module_object_id".into(), Val::Null),
        ("module_number".into(), Val::Null),
        ("current_type_observed_at".into(), Val::Null),
        ("current_type_visibility".into(), Val::Null),
        ("current_type_bytes".into(), Val::Null),
        ("current_type_schema".into(), Val::Null),
        ("query_plan_hash".into(), Val::Text("0x0000000000000009".into())),
        ("last_start_without_offset".into(), Val::Text("2020-01-01T08:00:00.003".into())),
    ]);
    NativeRow::of(&fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}

/// The row of the ranking for this statement, one of `of` in the cache.
pub fn ranked(row: &NativeRow, of: i64) -> NativeRow {
    let named = ["database_id", "plan_handle", "sql_handle", "statement_start_offset", "statement_end_offset"];
    let columns = row.columns().filter(|(name, _)| named.contains(name)).map(|(name, value)| (name, value.clone()));
    NativeRow::new(columns.chain([("statements", Val::Int(of))]))
}

pub fn module_row(sql: &str, xml: &str) -> NativeRow {
    let base = row();
    let context = crate::plan_cache::reads::cached_statements::context(&base).unwrap();
    let prefix = "CREATE PROCEDURE dbo.consume @Rows dbo.RowsType READONLY AS ";
    let header = format!("{prefix}{sql}");
    crate::row::replace(
        &base,
        &[
            ("statement_start_offset", Val::Int((prefix.encode_utf16().count() * 2) as i64)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", Val::Int((header.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(header)),
            ("text_complete", Val::Int(1)),
            ("module_database_id", Val::Int(context.database_id.into())),
            ("module_object_id", Val::Int(1001)),
            ("module_number", Val::Int(1)),
            ("statement_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
            ("statement_text", Val::Text(sql.into())),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
        ],
    )
}

pub fn decode(row: &NativeRow, limits: &Limits, origin: Option<PlanInputOrigin<'_>>) -> Result<MssqlCachedDefinition> {
    Ok(original(row, limits, origin, crate::test_support::engine())?.definition)
}
