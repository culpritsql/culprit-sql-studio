use super::*;
use crate::read::ReadError;
use culprit_model::Counter;
use culprit_mssql_knowledge::activity::reads::held::database_context::fixture::epoch_fields;
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::{context, reader_with_identity, row};
use culprit_mssql_knowledge::request_work::memory::capture::fixture::replies;
use culprit_protocol::source_read::SameAs;

fn output() -> Rec {
    replace(&row(), &[("wait_type", Val::Text("ASYNC_NETWORK_IO".into())), ("blocking_session_id", Val::Int(0))])
}

async fn output_lookup() -> GrantLookup {
    focused::native_lookup(&output(), true).await
}

fn reader(lookup: GrantLookup, rows: Vec<crate::read::ReadResult<Vec<Rec>>>) -> GrantReader<FakeRead> {
    from_reader(reader_with_identity(rows, IdentityDetail::AzureDatabase), Some(lookup))
}

#[tokio::test]
async fn output_question_reuses_exact_native_memory_rows_queries_scopes_and_original_close_without_a_second_census() {
    let mut source = reader(output_lookup().await, replies(vec![output()], true));
    let captured = source.observe().await.unwrap();
    assert!(captured.context.has_qualified_local_owner());
    assert_eq!(captured.grants.len(), 1);
    assert_eq!(source.query_count(), 5);
    let grant = &captured.grants[0];
    assert_eq!(grant.request.as_ref().unwrap().wait.as_ref().unwrap().native_type.as_deref(), Some("ASYNC_NETWORK_IO"));
    assert_eq!(grant.granted_kibibytes, Some(Counter::new(65_536)));
    assert!(grant.request.as_ref().unwrap().client.is_some());
    assert!(source.verify().await.unwrap());
    assert_eq!(
        source.query_count(),
        6,
        "same six Azure reads as existing focused memory, plus real SET when using ReadSession"
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn foreign_execution_stops_before_layout_or_grants_and_a_final_clock_or_member_change_cannot_verify() {
    let mut lookup = output_lookup().await;
    let Some(SourceReadExecutionScope::Local(scope)) = &mut lookup.execution else { panic!() };
    scope.database_writable = Some(false);
    let mut wrong = reader(lookup, replies(vec![output()], true));
    assert!(wrong.observe().await.is_err());
    assert_eq!(wrong.query_count(), 2);
    assert_eq!(wrong.close().await, SourceShutdown::Quiescent);
    for (change, expected_stop) in [
        (("physical_incarnation", Val::Text("another-member".into())), None),
        (("observed_at", Val::Text("2019-01-01T06:00:00Z".into())), Some(CollectionStop::InvalidPage)),
    ] {
        let mut native = replies(vec![output()], true);
        *native.last_mut().unwrap() = Ok(vec![replace(&context(), &[change])]);
        let mut changed = reader(output_lookup().await, native);
        changed.observe().await.unwrap();
        let completion = changed.verify().await;
        match expected_stop {
            Some(stop) => assert_eq!(CollectionStop::from_error(&completion.unwrap_err()), stop),
            None => assert!(!completion.unwrap()),
        }
        assert_eq!(changed.query_count(), 6);
        assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn every_failed_native_phase_stops_followups_and_preserves_unconfirmed_retirement_without_a_reconnect() {
    let budget = bounded_budget(&CollectionBudget::default());
    for index in 0..6 {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            let mut native = replies(vec![output()], true);
            native[index] = Err(ReadError::Stopped(stop));
            let mut io = FakeRead::new(native);
            if stop == CollectionStop::CancellationUnconfirmed {
                io.shutdown = SourceShutdown::Unconfirmed;
            }
            let reader = ActivityReader::new(
                io,
                ReadOptions { budget: budget.clone(), identity: IdentityDetail::AzureDatabase },
                "fixture.invalid".into(),
                1433,
            );
            let mut source = from_reader(reader, Some(output_lookup().await));
            let result = source.observe().await;
            if index == 5 {
                result.unwrap();
                assert!(source.verify().await.is_err());
            } else {
                assert!(result.is_err());
            }
            assert_eq!(source.query_count(), index as u32 + 1, "phase {index} {stop:?}");
            assert_eq!(
                source.close().await,
                if stop == CollectionStop::CancellationUnconfirmed {
                    SourceShutdown::Unconfirmed
                } else {
                    SourceShutdown::Quiescent
                }
            );
        }
    }
}

#[tokio::test]
async fn changed_request_or_a_missing_subject_has_no_detail_read() {
    let changed = replace(&output(), &[("request_generation", Val::Text("2020-01-01T07:58:02".into()))]);
    let mut source = reader(output_lookup().await, replies(vec![changed], false));
    let captured = source.observe().await.unwrap();
    assert!(captured.grants.is_empty());
    assert!(matches!(captured.participants, Some(GrantParticipants::Unverified)));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_partial_coverage_and_caller_caps_survive_the_same_reader_path() {
    let foreign = replace(
        &output(),
        &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43)), ("grant_sql_handle", Val::Null)],
    );
    let mut source = reader(output_lookup().await, replies(vec![output(), foreign], true));
    let captured = source.observe().await.unwrap();
    assert!(!captured.complete_scope);
    assert_eq!(captured.grants.len(), 1);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let caller = CollectionBudget {
        max_queries: 2,
        max_snapshot_rows: 1,
        page_rows: 1,
        statement_timeout_ms: 23,
        total_timeout_ms: 230,
        ..Default::default()
    };
    let actual = bounded_budget(&caller);
    assert!(actual.max_queries <= 2);
    assert_eq!(actual.max_snapshot_rows, 1);
    assert_eq!(actual.statement_timeout_ms, 23);
    assert_eq!(actual.total_timeout_ms, 230);
}

/// The question is about a request, so the answer counts if its server is known. That stands in its coverage.
#[tokio::test]
async fn an_answer_from_a_server_that_hides_its_start_says_so_whether_or_not_the_request_has_memory() {
    let hides = |row: Rec| replace(&row, &epoch_fields(false));
    let answers = |rows: Vec<Rec>, enrich| {
        let mut native = replies(rows, enrich);
        native[1] = Ok(vec![hides(context())]);
        *native.last_mut().unwrap() = Ok(vec![hides(context())]);
        native
    };
    let mut poll = from_reader(reader_with_identity(answers(vec![output()], true), IdentityDetail::Endpoint), None);
    let seen = poll.observe().await.unwrap();
    assert_eq!(poll.close().await, SourceShutdown::Quiescent);
    let scope = LocalResourceReadScope::for_question(SameAs::Request, &seen.context).unwrap();
    let asked = || GrantLookup { execution: Some(scope.clone().into()), ..lookup(&seen, false) };
    let without_memory = replace(&output(), &[("grant_session_id", Val::Null), ("grant_request_id", Val::Null)]);
    for (rows, enrich, grants) in [(vec![output()], true, 1), (vec![without_memory], false, 0)] {
        let mut source =
            from_reader(reader_with_identity(answers(rows, enrich), IdentityDetail::Endpoint), Some(asked()));
        let read = source.observe().await.unwrap();
        assert_eq!(read.grants.len(), grants);
        let coverage = read.coverage().unwrap();
        scope.check_answer(&read.context, coverage.hidden_start.as_deref()).unwrap();
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
