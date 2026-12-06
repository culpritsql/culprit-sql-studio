//! Native result rows shared by the decoder and scripted cache reader.
use crate::value::{Rec, Val};

pub(crate) const XML: &str = "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"SELECT 'private-value'\" /></Statements></Batch></BatchSequence></ShowPlanXML>";

pub(crate) fn row() -> Rec {
    let sql = "SELECT 'private-value' AS canary";
    let mut fields = crate::grants::fixture::row()
        .columns()
        .map(|(name, value)| (name.to_owned(), value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("statement_bytes".into(), Val::Int(sql.encode_utf16().count() as i64 * 2)),
        ("statement_text".into(), Val::Text(sql.into())),
        ("plan_bytes".into(), Val::Int(XML.encode_utf16().count() as i64 * 2)),
        ("query_plan".into(), Val::Text(XML.into())),
        ("encrypted".into(), Val::Bool(false)),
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
    Rec::of(&fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}
