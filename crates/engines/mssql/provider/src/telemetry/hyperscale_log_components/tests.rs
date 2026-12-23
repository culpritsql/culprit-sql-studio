use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::Counter;
pub(crate) fn layout_row() -> Rec {
    Rec::of(&[
        ("edition", Val::Int(5)),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("database_id", Val::Int(5)),
        ("performance_visibility", Val::Int(1)),
        ("supported_columns", Val::Int(10)),
    ])
}
pub(crate) fn native_row() -> Rec {
    Rec::of(&[
        ("database_id", Val::Int(5)),
        ("replica_id", Val::Null),
        ("file_id", Val::Int(1)),
        ("component_id", Val::Text("00000001-2222-3333-4444-555555555555".into())),
        ("role", Val::Int(1)),
        ("role_desc", Val::Null),
        ("current_max_log_rate_bps", Val::Int(9_007_199_254_740_993)),
        ("catchup_rate_bps", Val::Int(0)),
        ("catchup_distance_bytes", Val::Int(i64::MAX)),
        ("last_reported_time_without_offset", Val::Null),
    ])
}
#[tokio::test]
async fn exact_supported_layout_requires_positive_same_read_native_profile_and_column_contract() {
    for (field, value) in [
        ("edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("database_edition", Val::Text("GeneralPurpose".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("performance_visibility", Val::Int(0)),
        ("performance_visibility", Val::Null),
        ("supported_columns", Val::Int(9)),
        ("database_id", Val::Int(0)),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&layout_row(), &[(field, value)])])]);
        assert!(read_layout(&mut reader).await.is_err(), "{field}");
        assert_eq!(reader.calls.len(), 1);
        assert!(!reader.calls[0].sql.contains("FROM sys.dm_hs_database_log_rate("));
    }
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row()])]);
    assert_eq!(read_layout(&mut reader).await.unwrap().database_id(), 5);
}
#[test]
fn the_admitted_native_layout_rejects_late_database_and_value_mutations() {
    let layout = Layout::decode(&layout_row()).unwrap();
    let mut database =
        culprit_model::DatabaseIdentity::server(culprit_mssql_knowledge::ID, "app", "fixture.invalid", 1433, None);
    database.incarnation = Some("original-database".into());
    let original = layout.component(&native_row(), &database).unwrap();
    assert_eq!(original.current_max_log_rate_bps, Counter::new(9_007_199_254_740_993));
    assert_eq!(original.catchup_rate_bps, Counter::new(0));
    assert!(original.replica_id.is_none());
    for (field, value) in [
        ("database_id", Val::Int(6)),
        ("current_max_log_rate_bps", Val::Null),
        ("catchup_rate_bps", Val::Int(-1)),
        ("last_reported_time_without_offset", Val::Text("2026-11-18T12:00:00Z".into())),
    ] {
        let changed = replace(&native_row(), &[(field, value)]);
        assert!(layout.component(&changed, &database).is_err(), "{field}");
    }
    database.engine = culprit_model::EngineId::from_static("postgres");
    assert!(layout.component(&native_row(), &database).is_err());
}

#[test]
fn source_query_is_fixed_database_filtered_and_does_not_guess_documentation_aliases() {
    assert!(COMPONENTS.contains("TOP (@P1)"));
    assert!(COMPONENTS.contains("sys.dm_hs_database_log_rate(DB_ID())"));
    assert!(COMPONENTS.contains("WHERE database_id=DB_ID()"));
    assert!(!COMPONENTS.contains("(NULL)"));
    assert!(!COMPONENTS.contains("SELECT *"));
    assert!(LAYOUT.contains("c.system_type_id=48"));
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 10 + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(STANDALONE_QUERY_COUNT, 8);
    assert_eq!(budget.max_snapshot_rows, 1024);
    let strict =
        bounded_budget(&CollectionBudget { max_queries: 3, max_snapshot_rows: 1, ..CollectionBudget::default() });
    assert_eq!(strict.max_queries, 3);
    assert_eq!(strict.max_snapshot_rows, 1);
}
