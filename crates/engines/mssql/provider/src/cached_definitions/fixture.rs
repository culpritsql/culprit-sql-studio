//! Native result rows shared by the decoder and scripted cache reader.
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::plan_cache::reads::cached_definitions::fixture::row;

pub(crate) fn module_row(sql: &str, xml: &str) -> Rec {
    let base = row();
    let context = crate::cached_statements::context(&base).unwrap();
    let prefix = "CREATE PROCEDURE dbo.consume @Rows dbo.RowsType READONLY AS ";
    let header = format!("{prefix}{sql}");
    crate::resources::test_support::replace(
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
