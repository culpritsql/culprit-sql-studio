use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::Counter;
use culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::{layout, partial_layout};
use culprit_mssql_knowledge::workload_advice::QueryStoreScope;

#[tokio::test]
async fn hints_keep_replica_identity_and_hide_oversized_payloads_before_fetching_them() {
    let hint = "OPTION(USE HINT('fixture-private-canary'))";
    let row = Rec::of(&[
        ("query_hint_id", Val::Int(1)),
        ("query_id", Val::Int(3)),
        ("replica_group_id", Val::Int(1)),
        ("source_bytes", Val::Int(hint.encode_utf16().count() as i64 * 2)),
        ("query_hint_text", Val::Text(hint.into())),
        ("query_hint_failure_count", Val::Int(9_007_199_254_740_993)),
        ("last_query_hint_failure_reason_desc", Val::Null),
        ("native_source", Val::Int(-1)),
        ("native_source_name", Val::Text("USER".into())),
    ]);
    let mut reader = FakeRead::new(vec![Ok(vec![row.clone(), replace(&row, &[("replica_group_id", Val::Int(2))])])]);
    let facts = read_kind(&mut reader, Kind::Hints, &layout(), 3).await.unwrap().unwrap().rows;
    assert_ne!(facts[0].evidence().key(), facts[1].evidence().key());
    let TuningRow::Hint(value) = &facts[0] else { panic!("hint") };
    assert_eq!(value.failures, Counter::new(9_007_199_254_740_993));
    assert_eq!(value.native_source, Some(-1), "unknown native enum codes remain facts");
    assert_eq!(value.scope, QueryStoreScope::ReplicaGroup { id: "1".into() });
    assert!(matches!(&value.hint,DefinitionPayload::Available{text,..} if text==hint));
    let mut redacted = value.as_ref().clone();
    redacted.redact_for_grammar(crate::conn::standalone_owner().grammar());
    assert!(!serde_json::to_string(&redacted).unwrap().contains("fixture-private-canary"));
    let oversized =
        replace(&row, &[("source_bytes", Val::Int(PAYLOAD_NATIVE_BYTES + 2)), ("query_hint_text", Val::Null)]);
    let facts = read_kind(&mut FakeRead::new(vec![Ok(vec![oversized])]), Kind::Hints, &layout(), 3)
        .await
        .unwrap()
        .unwrap()
        .rows;
    assert!(matches!(
        &facts[0],
        TuningRow::Hint(value) if matches!(value.hint, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized })
    ));
    assert!(hints_sql(true, true).contains("DATALENGTH(query_hint_text)<=@P2"));
    let null_scope = replace(&row, &[("replica_group_id", Val::Null)]);
    let facts = read_kind(&mut FakeRead::new(vec![Ok(vec![null_scope.clone()])]), Kind::Hints, &layout(), 3)
        .await
        .unwrap()
        .unwrap()
        .rows;
    assert!(matches!(
        &facts[0],
        TuningRow::Hint(value) if value.scope == QueryStoreScope::Unknown
    ));
    let local_layout = partial_layout(false, &["hint_replica", "runtime_replica"]);
    let facts = read_kind(&mut FakeRead::new(vec![Ok(vec![null_scope.clone()])]), Kind::Hints, &local_layout, 3)
        .await
        .unwrap()
        .unwrap()
        .rows;
    assert!(matches!(
        &facts[0],
        TuningRow::Hint(value) if value.scope == QueryStoreScope::Local
    ));
    let local_layout = partial_layout(true, &["hint_replica", "runtime_replica"]);
    let facts = read_kind(&mut FakeRead::new(vec![Ok(vec![null_scope])]), Kind::Hints, &local_layout, 3)
        .await
        .unwrap()
        .unwrap()
        .rows;
    assert!(matches!(
        &facts[0],
        TuningRow::Hint(value) if value.scope == QueryStoreScope::Unknown
    ));
}
