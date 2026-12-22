use super::*;
use crate::activity::blocking::tests::{bound, owner, reader, replies, unconfirmed_reader, waiter};
use crate::read::ReadSession;
use culprit_protocol::{CollectionStop, activity::ActivityWaitOwner, request_work::RequestOrigin};
mod azure;

async fn lookup_and_context() -> (BlockingLookup, NativeReadContext) {
    let mut values = bound();
    values.push(Ok(vec![waiter(), owner()]));
    values.extend(bound());
    from_census(values).await
}

async fn from_census(
    values: Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>,
) -> (BlockingLookup, NativeReadContext) {
    let mut original = reader(values, CollectionBudget::default());
    let frame = crate::activity::census::capture(&mut original, None).await.unwrap();
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    let current = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let owners = current.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session).collect();
    let origin = RequestOrigin {
        target: &frame.context.target,
        partition: &frame.context.partition,
        database_writable: frame.snapshot.database_writable,
        observed_at: &frame.snapshot.at,
        actor: &current.key,
        statement_identity: current.statement_identity.as_ref().unwrap(),
    }
    .into_owned();
    let lookup = BlockingLookup {
        origin,
        epoch: frame.snapshot.epoch.clone().unwrap(),
        query_hash: current.query_hash.clone(),
        owner_sessions: owners,
    };
    (lookup, frame.context)
}

#[test]
fn the_selected_schema_lock_envelope_pays_twelve_total_and_preserves_every_tighter_caller_limit() {
    let budget = bounded_budget(&CollectionBudget::default());
    assert_eq!(budget.max_queries, 12);
    assert_eq!(super::super::activity::bounded_budget(&CollectionBudget::default()).max_queries, 8);
    assert_eq!(ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries, 11);
    assert_eq!(budget.statement_timeout_ms, 1_000);
    assert_eq!(budget.total_timeout_ms, 15_000);
    assert_eq!(budget.max_snapshot_rows, 500);
    let strict = CollectionBudget {
        max_queries: 4,
        max_snapshot_rows: 3,
        page_rows: 1,
        statement_timeout_ms: 200,
        total_timeout_ms: 400,
        ..Default::default()
    };
    assert_eq!(bounded_budget(&strict), strict);
}

#[tokio::test]
async fn a_tighter_total_caller_allowance_cannot_skip_the_last_native_authority_guard() {
    let (lookup, _) = lookup_and_context().await;
    let values = replies(vec![waiter(), owner()], true, true);
    let budget = bounded_budget(&CollectionBudget { max_queries: 9, ..Default::default() });
    let reader_budget = ReadSession::budget_after_setup(budget.clone()).unwrap();
    let io = crate::resources::test_support::FakeRead::new(values).with_query_limit(reader_budget.max_queries);
    let mut current = ActivityReader::new(
        io,
        ReadOptions { budget, identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(current.query_count(), 8);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_real_blocking_reader_observes_once_and_reuses_its_completed_native_final_bound() {
    let (lookup, _) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget { page_rows: 1, ..Default::default() });
    let mut capture = BlockingReader::new(
        reader(replies(vec![waiter(), owner()], true, true), budget),
        BlockingRequest { lookup, profile: None },
    );
    assert_eq!(capture.query_count(), 0);
    let read = capture.observe().await.unwrap();
    let captured_queries = capture.query_count();
    assert_eq!(captured_queries, 9);
    assert_eq!(read.frame.rows.len(), 2);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.query_count(), captured_queries, "verification cannot start a second native read");
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_safety_profile_checks_the_selected_source_and_the_original_connection_generation() {
    use crate::resources::test_support::FakeRead;
    let (lookup, context) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    for change_connection in [false, true] {
        let guard = crate::telemetry::scripted_profile::builtin(
            context.target.clone(),
            context.partition.clone(),
            context.database_writable,
            || true,
        );
        let io = FakeRead::new(replies(vec![waiter(), owner()], true, true)).with_generation(1);
        let io = if change_connection { io.change_generation_at(5) } else { io };
        let reader = ActivityReader::new(
            io,
            ReadOptions { budget: budget.clone(), identity: IdentityDetail::Endpoint },
            "fixture.invalid".into(),
            1433,
        );
        let mut capture = BlockingReader::new(
            reader,
            BlockingRequest {
                lookup: BlockingLookup {
                    origin: lookup.origin.clone(),
                    epoch: lookup.epoch.clone(),
                    query_hash: lookup.query_hash.clone(),
                    owner_sessions: lookup.owner_sessions.clone(),
                },
                profile: Some(guard.binding()),
            },
        );
        let result = capture.observe().await;
        if change_connection {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::SourceChanged);
        } else {
            let read = result.unwrap();
            assert_eq!(read.frame.rows.len(), 2);
            assert!(capture.verify().await.unwrap());
            assert_eq!(capture.query_count(), 9);
        }
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn incomplete_final_native_proof_and_unconfirmed_shutdown_never_publish_a_verified_capture() {
    let (lookup, _) = lookup_and_context().await;
    let budget = bounded_budget(&CollectionBudget::default());
    let mut values = replies(vec![waiter(), owner()], true, true);
    values[8] = Err(crate::read::ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
    let mut capture =
        BlockingReader::new(unconfirmed_reader(values, budget), BlockingRequest { lookup, profile: None });
    assert_eq!(
        CollectionStop::from_error(&capture.observe().await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert!(capture.verify().await.is_err());
    assert_eq!(capture.close().await, SourceShutdown::Unconfirmed);
}
