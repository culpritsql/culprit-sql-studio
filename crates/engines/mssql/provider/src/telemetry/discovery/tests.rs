use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::query_store::reads::history::fixture::authority;
use culprit_mssql_knowledge::query_store::reads::history::fixture::{replies, request};
use culprit_protocol::CollectionBudget;
#[tokio::test]
async fn discovery_binds_the_original_database_and_never_issues_sql_after_retirement() {
    use crate::telemetry::history_tests::{description_rows, history_reader};
    use culprit_protocol::SourceShutdown;
    use culprit_read::NativeHistoryCapture;
    let host = "fixture.invalid";
    let mut history =
        history_reader(FakeRead::new(description_rows()), CollectionBudget::default(), host.into(), 1433).unwrap();
    let owner = history.observe().await.unwrap().owner;
    assert_eq!(history.close().await, SourceShutdown::Quiescent);
    for active in [true, false] {
        let approval = crate::telemetry::scripted_profile::builtin(
            owner.target.clone(),
            owner.partition.clone(),
            owner.database_writable,
            move || active,
        );
        let mut reader = replies(5, vec![], "2026-11-10T08:01:00Z", authority(5))
            .with_generation(1)
            .with_binding(approval.guard().clone());
        let result = read(&mut reader, host, 1433, &request()).await;
        if active {
            assert!(result.unwrap().intervals.is_empty());
            assert_eq!(approval.guard().checked_binding().unwrap().target, owner.target);
        } else {
            assert!(result.is_err());
            assert!(reader.calls.is_empty());
        }
    }
}

/// The list of intervals and the texts of queries and plans are read outside a capture, so their own errors say where
/// they stopped.
#[tokio::test]
async fn a_read_without_a_capture_names_its_statement_and_what_it_was_asked_for() {
    use crate::read::{ReadError, scripted::scan_provider};
    use crate::telemetry::history_tests::{description_rows, history_reader};
    use culprit_model::{Error, error::TimeLimit, plan::digest};
    use culprit_protocol::{CollectionStop, query_definitions::hydration::BodyVersion};
    use culprit_read::NativeHistoryCapture;
    use std::sync::Mutex;

    let host = "fixture.invalid";
    let io = FakeRead::new(description_rows());
    let mut history = history_reader(io, CollectionBudget::default(), host.into(), 1433).unwrap();
    let header = history.observe().await.unwrap();
    let _ = history.close().await;
    let text = |kind| BodyRequest {
        owner: header.owner.clone(),
        interval: header.interval.clone(),
        versions: vec![BodyVersion {
            kind,
            native_id: "1".into(),
            identity: digest(b"identity"),
            digest: digest(b"text"),
            source_bytes: 10,
        }],
        budget: CollectionBudget::default(),
    };
    let intervals = request();
    let asked = Arc::new(Mutex::new(String::new()));
    let stalls = {
        let asked = asked.clone();
        move |sql: &str, _: &[crate::read::Parameter], _: usize| {
            *asked.lock().unwrap() = sql.into();
            (Err(ReadError::Stopped(CollectionStop::TimedOut)), None)
        }
    };
    let provider = scan_provider(host, 1433, Arc::new(stalls)).unwrap();
    let of_text = |error: Option<Error>| (error, header.interval.from.clone(), header.interval.until.clone());
    let list = provider.telemetry_intervals(&intervals, None).await.err();
    let query = provider.telemetry_definitions(&text(BodyKind::Query), None).await.err();
    let plan = provider.telemetry_definitions(&text(BodyKind::Plan), None).await.err();
    for ((error, from, until), stream) in [
        ((list, intervals.from.clone(), intervals.until.clone()), None),
        (of_text(query), Some("query-definitions")),
        (of_text(plan), Some("plan-definitions")),
    ] {
        let error = error.unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        let read = error.diagnostic().unwrap().stopped_read.as_ref().unwrap();
        assert_eq!((read.stream.as_deref(), read.page), (stream, None));
        assert_eq!(read.interval, Some(ReadInterval { from, until }));
        assert_eq!(read.statement.as_ref().unwrap().template_id, digest(asked.lock().unwrap().as_bytes()));
        assert_eq!((read.limit, read.stop_confirmed), (Some(TimeLimit::Statement), true));
    }
}
