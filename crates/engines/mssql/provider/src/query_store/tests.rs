use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::SourceShutdown;
pub(crate) fn variant_definition_row(sql: &str) -> Rec {
    let base = replace(&definition_row(sql), &[("family_variant_id", Val::Int(3))]);
    let mut fields = base.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("parent_query_id", Val::Int(1)),
        ("parent_context_settings_id", Val::Int(5)),
        ("parent_object_id", Val::Int(0)),
        ("parent_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("parent_query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("dispatcher_query_id", Val::Int(1)),
        ("dispatcher_definition_plan_id", Val::Int(2)),
        ("dispatcher_plan_hash", Val::Text("AABBCC0011223344".into())),
        ("dispatcher_plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    Rec::of(&fields)
}
#[tokio::test]
async fn definitions_read_complete_bounded_native_text_and_keep_private_literals_until_export() {
    let sql = "SELECT N'private-definition-canary'";
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![Rec::of(&[("id", Val::Int(3)), ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64))])]),
        Ok(vec![definition_row(sql)]),
    ]));
    let definition = reader.definitions(&["3".into()], definitions::Kind::Query, 1024).await.unwrap().remove(0);
    assert_eq!(definition.payload.text(), Some(sql));
    assert_eq!(definition.query.unwrap().query_id, "3");
    let redacted =
        DefinitionPayload::sql_with_grammar(definition.payload.text().unwrap(), crate::DRIVER.owner().grammar());
    let DefinitionPayload::Available { text, .. } = redacted else { panic!("safe SQL") };
    assert!(!text.contains("private-definition-canary"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
use culprit_mssql_knowledge::query_store::reads::fixture::definition_row;
