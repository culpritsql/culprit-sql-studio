use super::*;
use crate::postgres::fixtures::{
    self as fixture, AT, BACKEND, REQUEST, Reader as NativeReader, lock_point, statement_of,
};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_model::{
    coverage::StateSourceCoverage,
    error::{Error, ErrorCode, Result},
    error_detail::CollectionStop,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_pgwire::rows::Row;
use culprit_postgres_provider::native_test_support::inspection::{self as native_activity, Context};
use culprit_protocol::CollectionStatus;
use culprit_protocol::RecipePurpose;
use culprit_protocol::{
    ActivityPopulation, ActivityWaitOwner, CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown,
    TelemetryStream, TransactionWaitOwner, activity::BlockingClosureStatus,
};
use std::collections::VecDeque;

mod maintenance;

const PROCESS: &str = "2026-11-14T00:00:00Z";

fn actor_row(pid: &str, state: &str, database_oid: &str, database: &str, waiters: Option<&str>) -> Row {
    fixture::row(&[
        ("observed_at", Some(AT)),
        ("pid", Some(pid)),
        ("backend_start", Some(BACKEND)),
        ("backend_type", Some("client backend")),
        ("query_start", Some(REQUEST)),
        ("transaction_start", Some(REQUEST)),
        ("database_oid", Some(database_oid)),
        ("database", Some(database)),
        ("state", Some(state)),
        ("elapsed_ms", Some("60000")),
        ("transaction_ms", Some("60000")),
        ("wait_event_type", (pid == "42").then_some("Lock")),
        ("wait_event", (pid == "42").then_some("relation")),
        ("blocking_waiters", waiters),
        ("application_name", Some("native fixture client")),
    ])
}
fn waiter() -> Row {
    actor_row("42", "active", "16384", "shop", None)
}
fn owner() -> Row {
    actor_row("43", "idle in transaction", "16384", "shop", Some("[42]"))
}
fn edge(ids: &str) -> Row {
    fixture::row(&[("pid", Some("42")), ("owners", Some(ids))])
}
fn lock() -> Row {
    lock_point("relation", "AccessExclusiveLock", &[("0", false), ("43", true)])
}
fn lock_seen_at(at: &str) -> Row {
    let lock = lock();
    let fields = LOCK_FIELDS
        .map(|name| (name.to_owned(), if name == "observed_at" { Some(at.into()) } else { lock.text(name) }));
    Row::from_fields(fields)
}
const LOCK_FIELDS: [&str; 15] = [
    "pid",
    "observed_at",
    "waiter_matches",
    "single_backend",
    "actor_rows",
    "snapshot_rows",
    "blockers_complete",
    "mode",
    "locktype",
    "database_oid",
    "relation_oid",
    "object",
    "index_name",
    "elapsed_ms",
    "owners",
];
/// The prepared transaction behind the owner 0, as the server's list of its locks has it.
fn prepared_lock() -> Row {
    fixture::row(&[
        ("pid", Some("42")),
        ("wanted", Some("AccessExclusiveLock")),
        ("waited", None),
        ("granted", Some("RowExclusiveLock")),
        ("number", Some("-1/733")),
        ("xid", Some("733")),
        ("gid", Some("order-17")),
    ])
}
fn sql() -> Row {
    statement_of("42", "SELECT id FROM orders", false)
}
fn request(focus: ActivityRequestFocus) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(focus),
        budget: Route::Blocking.bounded(&CollectionBudget::default()),
    }
}
fn focus() -> ActivityRequestFocus {
    let original = crate::postgres::captures::bind_locked_point(
        native_activity::decode_row(waiter(), "16384").unwrap().facts.unwrap(),
    );
    fixture::focus_from(&fixture::original_source(), original)
}
async fn qualified_focus() -> ActivityRequestFocus {
    qualified_focus_on(180_000).await
}
async fn qualified_focus_on(version: u32) -> ActivityRequestFocus {
    let metadata = fixture::metadata_on_version(version, "f", PROCESS);
    let mut reader = NativeReader {
        replies: [Ok(vec![metadata]), Ok(vec![fixture::member("127.0.0.1")])].into(),
        ..Default::default()
    };
    let before = metadata::activity(&mut reader, "fixture.invalid", 9).await.unwrap();
    let context = Context::observe(&mut reader, &before).await.unwrap().unwrap().read_context().unwrap();
    let mut source = fixture::original_source();
    source.partition = context.partition;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.epoch = Some(before.activity_epoch());
    snapshot.database_writable = context.database_writable;
    snapshot.observed_from = context.observed_from;
    snapshot.observed_until = context.observed_until;
    snapshot.at = AT.into();
    snapshot.coverage = StateSourceCoverage::observed(source.source.clone(), 1, false);
    let original = crate::postgres::captures::bind_locked_point(
        native_activity::decode_row(waiter(), "16384").unwrap().facts.unwrap(),
    );
    fixture::focus_from(&source, original)
}
fn scripted() -> NativeReader {
    NativeReader {
        replies: VecDeque::from([
            Ok(vec![fixture::metadata_with("f", PROCESS)]),
            Ok(vec![fixture::member("127.0.0.1")]),
            Ok(vec![waiter()]),
            Ok(vec![edge("[0,43]")]),
            Ok(vec![owner()]),
            Ok(vec![waiter()]),
            Ok(vec![fixture::metadata_with("f", PROCESS)]),
            Ok(vec![fixture::member("127.0.0.1")]),
            // The chain is complete and checked. The rest only adds to it.
            Ok(vec![lock()]),
            Ok(vec![prepared_lock()]),
            Ok(vec![sql()]),
        ]),
        ..Default::default()
    }
}
fn source(io: NativeReader, request: &CollectionRequest) -> FrozenSource<BuiltinCaptureFiles> {
    let reader = FocusedReader::from_fixture(io, selected(request).unwrap(), request.budget.clone(), None, Ok(None));
    FrozenSource::bind(Box::new(reader), bind_postgres_blocking, request).unwrap()
}
#[tokio::test]
async fn focused_blocking_cannot_replace_the_role_of_the_verified_native_reader() {
    use culprit_read::NativeFrozenCapture;
    let request = request(qualified_focus().await);
    for changed in [false, true] {
        let mut reader = FocusedReader::from_fixture(
            scripted(),
            selected(&request).unwrap(),
            request.budget.clone(),
            None,
            Ok(None),
        );
        let mut read = reader.observe().await.unwrap();
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        if changed {
            read.frame.context.database_writable = Some(read.frame.context.database_writable != Some(true));
        }
        let bound = bind_postgres_blocking(read, &request);
        if changed {
            assert_eq!(CollectionStop::from_error(&bound.err().unwrap()), CollectionStop::InvalidPage);
        } else {
            assert_eq!(bound.unwrap().records.len(), 2);
        }
    }
}

#[tokio::test]
async fn original_native_member_and_request_bind_all_owner_roles_through_one_frozen_capture() {
    let request = request(qualified_focus().await);
    let mut source = source(scripted(), &request);
    let description = source.describe().await.unwrap();
    let (snapshot, result) = description.observation.focused_blocking_result().unwrap();
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(result.request_end, BlockingRequestState::SameStatement);
    assert_eq!(snapshot.observations, 2);
    assert!(!snapshot.coverage.complete_scope);
    let native_queries = source.query_count();
    assert_eq!(native_queries, 11);
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap()
    else {
        panic!()
    };
    let observations = records
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(row) = row else { panic!() };
            row.as_ref().clone()
        })
        .collect::<Vec<_>>();
    let edges = ActivityEvidence::blocking_observations_for_engine(
        &observations,
        &culprit_portable_roster::engine_ids::POSTGRES,
    )
    .unwrap();
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().any(|edge| matches!(
        edge.owner,
        ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, ref native_id } if native_id == "xid 733"
    ) && !edge.owner_observed));
    assert!(edges.iter().any(|edge| edge.owner_observed));
    let native_lock = observations[0].wait.as_ref().unwrap().resources.as_ref().unwrap()[0].native.as_deref();
    let Some(culprit_core::blocking::NativeLockEvidence::Postgres(point)) = native_lock else {
        panic!("original focused native lock point")
    };
    assert_eq!(point.resource.as_ref().unwrap().relation_oid, "16420");
    assert!(point.blockers.iter().any(|owner| owner.native_pid == "0" && owner.actor.is_none()));
    assert!(point.blockers.iter().any(|owner| owner.native_pid == "43" && owner.actor.is_some()));
    let idle_owner = point.blockers.iter().find(|owner| owner.native_pid == "43").unwrap();
    let context = idle_owner.output_context.as_ref().unwrap();
    assert_eq!(context.actor.as_ref(), Some(&observations[1].key));
    assert_eq!(context.current_requests, Some(culprit_model::Counter::new(0)));
    assert!(context.native_wait.is_none(), "a native NULL wait does not become client-output pressure");
    assert!(observations[1].idle && observations[1].statement_identity.is_none());
    assert!(
        matches!(observations[1].statement, DefinitionPayload::Unavailable { .. }),
        "an idle lock holder's previous SQL is not a statement-acquisition claim"
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), native_queries, "frozen paging and finish cannot read the database again");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), native_queries, "a closed source cannot reopen native work");
}

#[tokio::test]
async fn a_real_qualified_current_capture_can_be_an_explicit_later_parent_without_upgrading_the_original() {
    let original = focus();
    let captured = capture(&mut scripted(), "fixture.invalid", 9, &request(original.clone())).await.unwrap();
    let (_, result) = captured.description.observation.focused_blocking_result().unwrap();
    assert_eq!(result.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    assert_eq!(result.focus.partition, SourcePartition::Target);
    let TelemetryRecord::Activity(row) = &captured.records[0] else { panic!() };
    let current = fixture::focus_from(&captured.description, row.as_ref().clone());
    assert!(current.matches_parent(&captured.description, row, &current.parent));
    let later = capture(&mut scripted(), "fixture.invalid", 9, &request(current)).await.unwrap();
    let (_, result) = later.description.observation.focused_blocking_result().unwrap();
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(
        original.partition,
        SourcePartition::Target,
        "there is no production loop or retrospective source repair"
    );
}

#[tokio::test]
async fn request_reuse_missing_participants_and_native_scope_changes_never_borrow_sql_or_owner() {
    let focus = qualified_focus().await;
    for changed in
        [fixture::actor(BACKEND, "2026-11-15T09:30:00Z"), fixture::row(&[("observed_at", Some(AT)), ("pid", None)])]
    {
        let mut reader = scripted();
        reader.replies = [
            reader.replies.pop_front().unwrap(),
            reader.replies.pop_front().unwrap(),
            Ok(vec![changed]),
            Ok(vec![fixture::metadata_with("f", PROCESS)]),
            Ok(vec![fixture::member("127.0.0.1")]),
        ]
        .into();
        let captured = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.unwrap();
        let (_, result) = captured.description.observation.focused_blocking_result().unwrap();
        assert!(matches!(
            result.binding,
            FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged
        ));
        let coverage = &captured.description.observation.activity().unwrap().coverage;
        assert_eq!(coverage.why_partial, Some(culprit_model::coverage::WhyPartial::RequestsGone));
        assert!(captured.records.is_empty());
        assert!(reader.calls.iter().all(|sql| !sql.contains("pg_blocking_pids") && !sql.contains("AS query,")));
    }
    for field in ["member", "process", "role"] {
        let mut reader = scripted();
        match field {
            "member" => reader.replies[1] = Ok(vec![fixture::member("127.0.0.2")]),
            "process" => reader.replies[0] = Ok(vec![fixture::metadata_with("f", "2026-11-14T01:00:00Z")]),
            _ => reader.replies[0] = Ok(vec![fixture::metadata_with("t", PROCESS)]),
        }
        let error = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.calls.len(), 2, "scope refusal precedes actor/payload and blocker work");
    }
}

#[tokio::test]
async fn missing_selected_visibility_or_initial_native_owner_stops_before_optional_blocker_and_sql_reads() {
    let focus = qualified_focus().await;
    for missing in ["actor", "member"] {
        let mut reader = scripted();
        if missing == "actor" {
            reader.replies[2] = Ok(vec![fixture::row(&[
                ("observed_at", Some(AT)),
                ("pid", Some("42")),
                ("database_oid", Some("16384")),
                ("database", Some("shop")),
                // The real projection coalesces hidden a.state to a.backend_type, never SQL NULL.
                ("state", Some("client backend")),
                ("backend_start", None),
            ])]);
        } else {
            reader.replies[1] =
                Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let error = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.err().unwrap();
        if missing == "actor" {
            assert_eq!(error.code, ErrorCode::PermissionDenied);
            assert_eq!(reader.calls.len(), 3);
        } else {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
            assert_eq!(reader.calls.len(), 2);
        }
        assert!(reader.calls.iter().all(|sql| !sql.contains("pg_blocking_pids") && !sql.contains("AS query,")));
    }
}

#[tokio::test]
async fn final_statistics_visibility_loss_is_explicit_in_the_retained_focused_report() {
    let mut reader = scripted();
    reader.replies[6] = Ok(vec![fixture::metadata_with_visibility(180_000, "f", PROCESS, false)]);
    let captured = capture(&mut reader, "fixture.invalid", 9, &request(qualified_focus().await)).await.unwrap();
    let rows = captured
        .records
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(observation) = row else { panic!() };
            ActivityFrameRow { observation, reference: None }
        })
        .collect::<Vec<_>>();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &captured.description,
        &rows,
        true,
        &culprit_postgres_provider::native_test_support::inspection::roster(),
    )
    .unwrap();
    let snapshot = captured.description.observation.activity().unwrap();
    assert_eq!(snapshot.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(report.binding, FocusedRequestBinding::Matched, "the independently observed original key stays exact");
    assert_eq!(report.source_state, culprit_model::coverage::SourceState::Partial);
    assert!(
        report.limitations.iter().any(|limitation| limitation == &culprit_model::t!("view.blocking.limit.visibility"))
    );
}

#[tokio::test]
async fn a_statement_that_ends_during_the_walk_keeps_the_chain_and_says_so() {
    let focus = qualified_focus().await;
    for (last, expected) in [
        (fixture::actor(BACKEND, "2026-11-15T09:30:00Z"), BlockingRequestState::Changed),
        (fixture::row(&[("observed_at", Some(AT)), ("pid", None)]), BlockingRequestState::Missing),
    ] {
        let mut reader = scripted();
        reader.replies[5] = Ok(vec![last]);
        let captured = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.unwrap();
        let (_, result) = captured.description.observation.focused_blocking_result().unwrap();
        assert_eq!(result.request_end, expected);
        assert_eq!(result.membership, FocusedRequestMembership::Observed);
        assert_eq!(captured.records.len(), 2);
    }
}

#[tokio::test]
async fn participant_limit_is_a_partial_positive_while_native_stops_abort_without_fallback() {
    let focus = qualified_focus().await;
    let mut limited = request(focus.clone());
    limited.budget.max_snapshot_rows = 1;
    limited.budget.page_rows = 1;
    let mut reader = scripted();
    // No owner context or lock detail fits this prefix. The one waiter in it still learns which transaction it waits for.
    reader.replies.remove(8);
    reader.replies.remove(4);
    let captured = capture(&mut reader, "fixture.invalid", 9, &limited).await.unwrap();
    let (_, result) = captured.description.observation.focused_blocking_result().unwrap();
    let snapshot = captured.description.observation.activity().unwrap();
    assert_eq!(result.closure.status, BlockingClosureStatus::ParticipantLimit);
    assert_eq!(snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(captured.records.len(), 1);
    assert!(reader.calls.iter().all(|sql| !sql.contains("owner_context AS") && !sql.contains("blockers_complete")));
    for stop in
        [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::QueryLimit, CollectionStop::ByteLimit]
    {
        let mut reader = scripted();
        reader.replies[4] = Err(stop.error());
        let error = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.calls.len(), 5);
    }
}

fn answered(code: ErrorCode, state: &str) -> Error {
    use culprit_model::error::{DatabaseCode, DatabaseFailure};
    Error::database(code, DatabaseFailure::Other, DatabaseCode::sql_state(state))
}

#[tokio::test]
async fn a_part_that_does_not_come_costs_the_chain_nothing() {
    use culprit_protocol::activity::{AnswerPart::*, MissingPart, MissingReason};
    let focus = qualified_focus().await;
    let denied = || answered(ErrorCode::PermissionDenied, "42501");
    let waited = || answered(ErrorCode::Timeout, "55P03");
    let refused = |part, code| MissingPart { part, reason: MissingReason::Refused { code } };
    let late = |part| MissingPart { part, reason: MissingReason::NotInTime };
    for (at, error, missing, calls) in [
        (8, denied(), vec![refused(Locks, ErrorCode::PermissionDenied)], 11),
        (8, waited(), vec![refused(Locks, ErrorCode::Timeout)], 11),
        (9, denied(), vec![refused(TransactionName, ErrorCode::PermissionDenied)], 11),
        (10, denied(), vec![refused(Statements, ErrorCode::PermissionDenied)], 11),
        // The session ends with a statement that ran out of time, so nothing is asked after it.
        (8, answered(ErrorCode::Timeout, "57014"), vec![late(Locks), late(TransactionName), late(Statements)], 9),
        (8, CollectionStop::TimedOut.error(), vec![late(Locks), late(TransactionName), late(Statements)], 9),
        (9, CollectionStop::TimedOut.error(), vec![late(TransactionName), late(Statements)], 10),
        (10, CollectionStop::TimedOut.error(), vec![late(Statements)], 11),
    ] {
        let mut reader = scripted();
        reader.replies[at] = Err(error);
        let captured = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.unwrap();
        let (snapshot, result) = captured.description.observation.focused_blocking_result().unwrap();
        assert_eq!((&result.chain.missing, reader.calls.len()), (&missing, calls), "{at}");
        assert_eq!(result.closure.status, BlockingClosureStatus::Observed);
        assert_eq!(result.request_end, BlockingRequestState::SameStatement);
        assert_eq!((snapshot.observations, captured.records.len()), (2, 2));
        let TelemetryRecord::Activity(waiter) = &captured.records[0] else { panic!() };
        let wait = waiter.wait.as_ref().unwrap();
        assert!(wait.owners.iter().any(|owner| owner.session().is_some_and(|owner| owner.id == "43")));
        let prepared = wait.owners.iter().find_map(|owner| match owner {
            ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared } => Some(&**native_id),
            _ => None,
        });
        let is_unnamed = missing.iter().any(|one| one.part == TransactionName);
        assert_eq!(prepared, Some(if is_unnamed { "0" } else { "xid 733" }), "the waiter still waits for it");
        assert_eq!(wait.resources.is_none(), missing.iter().any(|one| one.part == Locks));
        assert_eq!(!waiter.statement.is_available(), missing.iter().any(|one| one.part == Statements));
    }
}

#[tokio::test]
async fn whatever_leaves_the_server_unknown_ends_the_question_after_the_chain_too() {
    let focus = qualified_focus().await;
    for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed, CollectionStop::SourceChanged] {
        for at in [8, 9, 10] {
            let mut reader = scripted();
            reader.replies[at] = Err(stop.error());
            let error = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.err().unwrap();
            assert_eq!((CollectionStop::from_error(&error), reader.calls.len()), (stop, at + 1));
        }
    }
    let mut reader = scripted();
    reader.replies[8] = Err(answered(ErrorCode::QueryFailed, "57P01"));
    assert!(capture(&mut reader, "fixture.invalid", 9, &request(focus)).await.is_err(), "the server shuts down");
}

#[tokio::test]
async fn the_answer_covers_the_time_of_the_locks_that_were_read_last() {
    let request = request(qualified_focus().await);
    let until = async |mut reader: NativeReader| {
        let captured = capture(&mut reader, "fixture.invalid", 9, &request).await.unwrap();
        captured.description.observation.focused_blocking_result().unwrap().0.observed_until.clone()
    };
    let checked = until(scripted()).await;
    let later = "2026-11-15T10:00:09Z";
    assert!(checked.as_str() < later);
    let mut reader = scripted();
    reader.replies[8] = Ok(vec![lock_seen_at(later)]);
    assert_eq!(until(reader).await, culprit_model::time::canonical_time(later).unwrap());
}

/// The server's answer to the texts takes longer than their time limit, and that costs the connection.
struct TooSlowForTexts(NativeReader);
#[async_trait::async_trait]
impl culprit_pgwire_host::read::QueryRead for TooSlowForTexts {
    fn connection_generation(&self) -> Option<u64> {
        (!self.connection_ended()).then_some(1)
    }
    fn connection_ended(&self) -> bool {
        self.0.calls.len() == 11
    }
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.0.query(sql, limit).await
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: culprit_pgwire_host::ArrayParameter,
        limit: usize,
    ) -> Result<Vec<Row>> {
        self.0.query_array_rows(sql, values, limit).await
    }
}
impl culprit_protocol::text_query::MeteredQuery for TooSlowForTexts {
    fn queries(&self) -> u32 {
        self.0.queries()
    }
}
#[async_trait::async_trait]
impl culprit_pgwire_host::read::NativeRead for TooSlowForTexts {
    fn metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        self.0.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.0.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.0.close().await
    }
}

#[tokio::test]
async fn a_checked_chain_outlives_the_connection_that_its_last_question_cost() {
    use culprit_read::NativeFrozenCapture;
    let request = request(qualified_focus().await);
    let mut native = scripted();
    native.replies[10] = Err(CollectionStop::TimedOut.error());
    let selected = selected(&request).unwrap();
    let mut reader =
        FocusedReader::from_fixture(TooSlowForTexts(native), selected, request.budget.clone(), None, Ok(None));
    assert_eq!(reader.observe().await.unwrap().frame.rows.len(), 2);
    assert!(reader.verify().await.unwrap());
}

#[test]
fn lazy_recipe_and_every_caller_dimension_remain_stricter_without_a_runtime_or_connection() {
    for requested in [CollectionBudget::default(), CollectionBudget::upper_limits()] {
        let profile = Route::Blocking.bounded(&requested);
        profile.validate().expect("source profile preserves coherent page/total byte bounds");
        assert_eq!(profile.total_bytes, 1024 * 1024);
        assert_eq!(profile.page_bytes, 1024 * 1024);
        assert!(profile.page_rows <= requested.page_rows);
        assert!(profile.max_queries <= requested.max_queries);
    }
    let provider = crate::postgres::PostgresBinding::new(&culprit_protocol::connection::ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
        host: "fixture.invalid".into(),
        port: Some(9),
        database: Some("shop".into()),
        ..Default::default()
    })
    .unwrap();
    let request = request(focus());
    assert_eq!(provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap().query_count(), 0);
    let descriptor =
        crate::postgres::recipes::declarations().into_iter().find(|recipe| recipe.id == "postgres.blocking").unwrap();
    assert_eq!(descriptor.purpose, RecipePurpose::Investigation);
    assert!(!matches!(descriptor.admission, RecipeAdmission::Measured(_)));
    assert!(!RecipeSelector::Collection(TelemetryCollection::Activity).matches(&request));
    let mut strict = request.budget.clone();
    strict.max_queries = 1;
    strict.max_snapshot_rows = 1;
    strict.page_rows = 1;
    strict.statement_timeout_ms = 1;
    strict.total_timeout_ms = 1;
    strict.page_bytes = 1024;
    strict.total_bytes = 1024;
    strict.validate().unwrap();
    assert_eq!(Route::Blocking.bounded(&strict), strict);
}

struct Factory(std::sync::Mutex<Option<NativeReader>>);
#[async_trait::async_trait]
impl culprit_native_collector::collector::capture::SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles>
    for Factory
{
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        culprit_native_collector::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(source(self.0.lock().unwrap().take().expect("one owned source acquisition"), request)))
    }
}

#[tokio::test]
async fn the_generic_capture_owner_requires_confirmed_close_and_never_publishes_a_failed_provisional_closure() {
    use culprit_admission::SourceGate;
    use culprit_native_collector::collector::capture::collect_once;
    use tokio_util::sync::CancellationToken;
    let requested = request(qualified_focus().await);
    let directory = tempfile::tempdir().unwrap();
    let gate = SourceGate::default();
    let complete = collect_once(
        &gate,
        &Factory(std::sync::Mutex::new(Some(scripted()))),
        requested.clone(),
        &directory.path().join("complete"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(complete.status, CollectionStatus::Complete);
    assert_eq!(complete.source_queries, 11);
    assert_eq!(complete.files.iter().map(|file| file.rows).sum::<u32>(), 2);
    assert!(!gate.is_closed());

    let mut unknown = scripted();
    unknown.unconfirmed = true;
    let gate = SourceGate::default();
    let incomplete = collect_once(
        &gate,
        &Factory(std::sync::Mutex::new(Some(unknown))),
        requested.clone(),
        &directory.path().join("unconfirmed"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(incomplete.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
    assert_eq!(incomplete.source_queries, 11);
    assert!(gate.is_closed(), "an uncertain native owner cannot be reused by another question");

    let mut stopped = scripted();
    stopped.query_limit = Some(4);
    let gate = SourceGate::default();
    let incomplete = collect_once(
        &gate,
        &Factory(std::sync::Mutex::new(Some(stopped))),
        requested,
        &directory.path().join("caller-limit"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(incomplete.status, CollectionStatus::Incomplete(CollectionStop::QueryLimit));
    assert_eq!(incomplete.source_queries, 4);
    assert!(incomplete.description.is_none());
    assert_eq!(incomplete.files.iter().map(|file| file.rows).sum::<u32>(), 0);
    assert!(!gate.is_closed(), "the same source's confirmed close settles an ordinary budget stop");
}

#[tokio::test]
async fn the_final_native_member_process_and_role_guard_runs_before_any_completed_frame_can_escape() {
    let focus = qualified_focus().await;
    for field in ["member", "process", "role"] {
        let mut reader = scripted();
        match field {
            "member" => reader.replies[7] = Ok(vec![fixture::member("127.0.0.2")]),
            "process" => reader.replies[6] = Ok(vec![fixture::metadata_with("f", "2026-11-14T01:00:00Z")]),
            _ => reader.replies[6] = Ok(vec![fixture::metadata_with("t", PROCESS)]),
        }
        let error = capture(&mut reader, "fixture.invalid", 9, &request(focus.clone())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.calls.len(), if field == "member" { 8 } else { 7 });
    }
    let mut unavailable = focus;
    unavailable.database_writable = None;
    let mut reader = scripted();
    let error = capture(&mut reader, "fixture.invalid", 9, &request(unavailable)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(reader.calls.len(), 2, "unmatched original role provenance cannot be filled by a current read");
}

/// The shared guard delegates to the actual scripted native reader; it does not interpret any SQL or output.
struct ProfiledBlockingRead {
    native: NativeReader,
    guard: culprit_read::NativeProfileGuard,
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    retire_after: Option<usize>,
}
#[async_trait::async_trait]
impl culprit_pgwire_host::read::QueryRead for ProfiledBlockingRead {
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.guard.check_connection(Some(1))?;
        let result = self.native.query(sql, limit).await;
        if self.retire_after == Some(self.native.calls.len()) {
            self.active.store(false, std::sync::atomic::Ordering::Release);
        }
        result
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: culprit_pgwire_host::ArrayParameter,
        limit: usize,
    ) -> Result<Vec<Row>> {
        self.guard.check_connection(Some(1))?;
        let result = self.native.query_array_rows(sql, values, limit).await;
        if self.retire_after == Some(self.native.calls.len()) {
            self.active.store(false, std::sync::atomic::Ordering::Release);
        }
        result
    }
}
impl culprit_protocol::text_query::MeteredQuery for ProfiledBlockingRead {
    fn queries(&self) -> u32 {
        self.native.queries()
    }
}

#[async_trait::async_trait]
impl culprit_pgwire_host::read::NativeRead for ProfiledBlockingRead {
    fn metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        self.native.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.native.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}
#[tokio::test]
async fn builtin_focused_blocking_uses_the_same_native_reader_and_refuses_every_retired_dispatch_but_no_later_major() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let scope_of = |original: &ActivityRequestFocus| DiagnosticScope {
        target: original.target.clone(),
        partition: original.partition.clone(),
        source: original.source.clone(),
        native_epoch: original.epoch.clone(),
        population: DiagnosticPopulation::Activity {
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        },
        measurement_scope: culprit_model::MeasurementScope::Database,
        only_writer: false,
        hidden_start: None,
    };
    let original = qualified_focus().await;
    let (scope, request) = (scope_of(&original), self::request(original));
    let recipe =
        crate::postgres::recipes::declarations().into_iter().find(|recipe| recipe.id == "postgres.blocking").unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!() };
    for stop in std::iter::once(None).chain((1..=11).map(Some)) {
        let active = Arc::new(AtomicBool::new(true));
        let flag = active.clone();
        let admission = SourceProfileAdmission::for_builtin(
            digest(b"original-blocking-route"),
            policy.as_ref().clone(),
            Some(RecipeCostScope::Activity(scope.clone())),
            request.budget.clone(),
            move || flag.load(Ordering::Acquire),
        )
        .unwrap();
        assert!(admission.qualification().is_none());
        let profile = ReadProfile::bind(&request, &admission).unwrap();
        let mut reader =
            ProfiledBlockingRead { native: scripted(), guard: profile.guard.clone(), active, retire_after: stop };
        let capture = capture_with_profile(
            &mut reader,
            "fixture.invalid",
            9,
            &request,
            Some(&profile),
            culprit_postgres_provider::native_test_support::inspection::owner().grammar(),
        )
        .await;
        if let Some(stop) = stop {
            assert!(capture.is_err(), "retired after native dispatch {stop}");
            assert_eq!(reader.native.calls.len(), stop);
            reader.active.store(true, Ordering::Release);
            assert!(profile.guard.ensure_active().is_err());
        } else {
            let captured = capture.unwrap();
            let (_, result) = captured.description.observation.focused_blocking_result().unwrap();
            assert_eq!(result.binding, FocusedRequestBinding::Matched);
            assert_eq!(reader.native.calls.len(), 11);
            assert_eq!(captured.records.len(), 2);
        }
    }
    let original = qualified_focus_on(200_000).await;
    let (scope, request) = (scope_of(&original), self::request(original));
    let admission = SourceProfileAdmission::for_builtin(
        digest(b"original-blocking-route"),
        *policy,
        Some(RecipeCostScope::Activity(scope)),
        request.budget.clone(),
        || true,
    )
    .unwrap();
    let profile = ReadProfile::bind(&request, &admission).unwrap();
    let mut reader = ProfiledBlockingRead {
        native: scripted(),
        guard: profile.guard.clone(),
        active: Arc::new(AtomicBool::new(true)),
        retire_after: None,
    };
    for metadata in [0, 6] {
        reader.native.replies[metadata] = Ok(vec![fixture::metadata_on_version(200_000, "f", PROCESS)]);
    }
    let captured = capture_with_profile(
        &mut reader,
        "fixture.invalid",
        9,
        &request,
        Some(&profile),
        culprit_postgres_provider::native_test_support::inspection::owner().grammar(),
    )
    .await
    .unwrap();
    assert_eq!((captured.records.len(), reader.native.calls.len()), (2, 11), "nobody has measured this major yet");
}

#[tokio::test]
async fn an_idle_blocker_shows_what_it_ran_last_as_that_and_never_as_what_it_runs() {
    let request = request(qualified_focus().await);
    for (last, cut, shown) in [
        ("UPDATE orders SET total = 0 WHERE id = 7", false, Ok("UPDATE orders SET total = ? WHERE id = ?")),
        ("UPDATE orders SET total = 0 WHERE i", true, Ok("UPDATE orders SET total = ? WHERE i…")),
        ("<insufficient privilege>", false, Err(PayloadUnavailable::Restricted)),
    ] {
        let mut reader = scripted();
        reader.replies[10] = Ok(vec![sql(), statement_of("43", last, cut)]);
        let captured = capture(&mut reader, "fixture.invalid", 9, &request).await.unwrap();
        let rows = captured
            .records
            .iter()
            .map(|row| {
                let TelemetryRecord::Activity(observation) = row else { panic!() };
                ActivityFrameRow { observation, reference: None }
            })
            .collect::<Vec<_>>();
        let [waiter, holder] = rows.as_slice() else { panic!("the waiter and its blocker") };
        assert!(waiter.observation.statement.is_available() && waiter.observation.previous.is_none());
        assert!(holder.observation.idle && !holder.observation.statement.is_available());
        let previous = holder.observation.previous.as_ref().and_then(|previous| previous.text()).unwrap();
        assert_eq!(previous.is_cut(), cut);
        match (previous, shown) {
            (DefinitionPayload::Available { .. }, Ok(shown)) => assert_eq!(previous.shown_text().unwrap(), shown),
            (DefinitionPayload::Unavailable { reason }, Err(shown)) => assert_eq!(*reason, shown),
            other => panic!("{other:?}"),
        }
        let report = culprit_core::analysis::focused_blocking::explain_in_roster(
            &captured.description,
            &rows,
            true,
            &culprit_postgres_provider::native_test_support::inspection::roster(),
        )
        .unwrap();
        let chain = &report.blocking.as_ref().unwrap().chains;
        let head = chain.iter().find_map(|chain| chain.tree.context.as_ref().filter(|head| head.id == "43")).unwrap();
        assert_eq!(head.sql.as_deref(), shown.ok());
        assert_eq!(head.sql_context, shown.ok().map(|_| culprit_protocol::SessionStatementContext::PreviousStatement));
    }
}
