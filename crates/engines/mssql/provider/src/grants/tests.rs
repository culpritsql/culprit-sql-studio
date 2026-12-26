use super::*;
use crate::value::Rec;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::Counter;
use culprit_model::{Coverage, Environment, LocalizedText, SourceState, message, t};

pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::layout_row;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::row;
fn scoped_reader(rows: Vec<Rec>, before: Rec, after: Rec) -> FakeRead {
    FakeRead::new(vec![
        Ok(vec![platform()]),
        Ok(vec![before]),
        Ok(vec![layout_row(true, &COLUMNS)]),
        Ok(rows),
        Ok(vec![after]),
    ])
}

#[tokio::test]
async fn exact_cache_entries_remain_separate_with_their_native_owner_and_original_counters() {
    let first = row();
    let second =
        replace(&row(), &[("plan_generation_num", Val::Int(2)), ("total_grant_kb", Val::Int(9007199254740993))]);
    let mut reader =
        scoped_reader(vec![first, second], authority("2020-01-01T06:02:00Z"), authority("2020-01-01T06:02:01Z"));
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let read = collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap();
    assert!(read.context.is_valid());
    assert!(read.context.partition.is_qualified());
    assert_eq!(read.observations.len(), 2, "one hash is not one native cache incarnation");
    assert_ne!(
        read.observations[0].context.identity.row_name().unwrap().into_text(),
        read.observations[1].context.identity.row_name().unwrap().into_text()
    );
    assert_eq!(read.observations[0].total_grant_kibibytes, Some(Counter::new(20)));
    assert_eq!(read.observations[1].total_grant_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(read.coverage.state, SourceState::Partial, "hash-selected rows are not a complete cache inventory");
    assert!(!read.coverage.complete_scope);
    assert_eq!(reader.calls.len(), 5);
    assert_eq!(reader.closed, 1);
    assert!(reader.calls.iter().all(
        |call| !call.sql.contains("sys.dm_exec_query_plan") && !call.sql.contains("sys.query_store_runtime_stats")
    ));
}

#[tokio::test]
async fn equal_native_clocks_do_not_make_independent_reads_the_same_capture() {
    let mut captures = Vec::new();
    let hashes = vec!["0x0123456789ABCDEF".into()];
    for _ in 0..2 {
        let mut reader =
            scoped_reader(vec![row()], authority("2020-01-01T06:02:00Z"), authority("2020-01-01T06:02:00Z"));
        captures.push(
            collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
                .await
                .unwrap(),
        );
    }
    assert_eq!(captures[0].context, captures[1].context);
    assert_eq!(captures[0].coverage, captures[1].coverage);
    assert_eq!(captures[0].observations, captures[1].observations);
    assert_ne!(captures[0].capture, captures[1].capture);
}

#[tokio::test]
async fn no_selected_cache_entries_remains_partial_without_claiming_an_empty_cache() {
    let mut reader = scoped_reader(vec![], authority("2020-01-01T06:02:00Z"), authority("2020-01-01T06:02:01Z"));
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let read = collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap();
    assert!(read.context.is_valid());
    assert!(read.observations.is_empty());
    assert_eq!(read.coverage.state, SourceState::Partial);
    assert_eq!(read.coverage.records, 0);
    assert!(!read.coverage.complete_scope);
    assert_eq!(reader.calls.len(), 5);
    assert_eq!(reader.closed, 1);
}

#[tokio::test]
async fn selected_grants_cannot_replace_the_read_budget_to_complete_a_final_owner_check() {
    let mut reader = scoped_reader(vec![row()], authority("2020-01-01T06:02:00Z"), authority("2020-01-01T06:02:01Z"))
        .with_query_limit(4);
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let error = collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(reader.calls.len(), 4);
    assert_eq!(reader.closed, 1);
}

#[tokio::test]
async fn missing_member_keeps_a_partial_raw_point_but_source_change_and_unconfirmed_close_publish_nothing() {
    let unknown = replace(&authority("2020-01-01T06:02:00Z"), &[("replica_id", Val::Null)]);
    let mut reader = scoped_reader(vec![row()], unknown.clone(), unknown);
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let read = collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap();
    assert!(!read.context.partition.is_qualified());
    assert_eq!(read.observations.len(), 1);
    assert_eq!(read.observations[0].total_grant_kibibytes, Some(Counter::new(20)));
    assert_eq!(read.coverage.state, SourceState::Partial);
    for (name, value) in [
        ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("local_started_ticks", Val::Int(200)),
    ] {
        let after = replace(&authority("2020-01-01T06:02:01Z"), &[(name, value)]);
        let mut reader = scoped_reader(vec![row()], authority("2020-01-01T06:02:00Z"), after);
        let error =
            collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
                .await
                .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{name}");
        assert_eq!(reader.closed, 1);
        assert_eq!(reader.calls.len(), 5);
    }
    let mut reader = scoped_reader(vec![row()], authority("2020-01-01T06:02:00Z"), authority("2020-01-01T06:02:01Z"));
    reader.shutdown = SourceShutdown::Unconfirmed;
    let error = collect_from(&mut reader, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
}

#[tokio::test]
async fn duplicate_entries_and_terminal_native_stops_do_not_trigger_more_sql() {
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let mut duplicate = FakeRead::new(vec![Ok(vec![layout_row(true, &COLUMNS)]), Ok(vec![row(), row()])]);
    assert!(application(&mut duplicate, &hashes).await.is_err());
    assert_eq!(duplicate.calls.len(), 2);
    let mut stopped = FakeRead::new(vec![Err(crate::read::ReadError::Stopped(CollectionStop::Cancelled))]);
    let error = collect_from(&mut stopped, &hashes, "fixture.invalid", 1433, culprit_admission::observation_identity)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(stopped.calls.len(), 1);
    assert_eq!(stopped.closed, 1);
    let mut invalid = FakeRead::new(vec![]);
    let bad = vec!["0x0);DROP TABLE x;--".into()];
    assert!(
        collect_from(&mut invalid, &bad, "fixture.invalid", 1433, culprit_admission::observation_identity)
            .await
            .is_err()
    );
    assert!(invalid.calls.is_empty(), "invalid selectors cannot reach owner discovery or data SQL");
    assert_eq!(invalid.closed, 1);
}

#[tokio::test]
async fn a_scan_without_workload_selectors_keeps_a_source_gap_without_opening_cache_discovery() {
    let provider = crate::MssqlProvider {
        endpoint_host: "no-database.invalid".into(),
        endpoint_port: 1,
        environment: Environment::Development,
        pool: std::sync::Arc::new(crate::conn::Pool::new(
            crate::test_support::config(1, "unopened", "unused", "culprit"),
            None,
        )),
    };
    let probe = crate::probe::Probe {
        version: "16.0.0.0".into(),
        capabilities: crate::probe::observed(3, Some(16), false),
        edition: "fixture".into(),
        database: "unopened".into(),
        data_bytes: None,
        can_view_database_state: Some(true),
        can_view_server_state: Some(true),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        login: "fixture".into(),
        user: "fixture".into(),
        started_at: Ok(None),
        query_store: crate::probe::QueryStoreProbe::Failed(crate::read::invalid_data()),
    };
    let mut coverage = Coverage::default();
    assert!(collect_application(&crate::collect::Scan(&provider), &probe, &mut coverage, &[]).await.is_none());
    let outcomes = coverage.outcomes();
    let [outcome] = outcomes.as_slice() else { panic!("one explicit native-source gap") };
    assert_eq!(outcome.source, crate::sources::GRANTS.name);
    assert_eq!(outcome.state, SourceState::Unavailable);
    assert_eq!(outcome.reason_text(), Some(t!("provider.mssql.grants.no_selectors").as_str()));
    assert_eq!(
        outcome.reason.as_ref().and_then(LocalizedText::source).cloned(),
        Some(message!("provider.mssql.grants.no_selectors"))
    );
    assert_eq!(provider.pool.source_shutdown(), SourceShutdown::Quiescent);

    let mut native = FakeRead::new(vec![]);
    let error = collect_from(&mut native, &[], "no-database.invalid", 1, culprit_admission::observation_identity)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert!(native.calls.is_empty(), "missing selectors cannot reach source metadata or a cache read");
    assert_eq!(native.closed, 1);
}
