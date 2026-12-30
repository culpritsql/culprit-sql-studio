use crate::activity::MssqlActivityPoint;
use crate::activity::reads::held::fixture::{baseline_reader, census_row, reader, reader_of_moments, replace};
use crate::activity::reads::held::{ActivityRecord, rows, telemetry::participants::census_budget};
use crate::activity::reads::roster::{self, Roster};
use crate::activity::reads::{IdentityDetail, sql};
use crate::activity::session_context::{
    MssqlIdleSessionConnection, MssqlRequestExecution, MssqlSessionContext, MssqlSessionTransaction,
};
use crate::row::{NativeRow, Val};
use crate::session::{ReadError, scripted::refusal};
use crate::sql_parameter::SqlParameter;
use crate::test_support::{activity::ActivitySource, request_memory::context};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{Counter, MeasurementScope};
use culprit_protocol::activity::{
    ActivityIndex as NativeActivityIndex, ActivitySession as _, CountedSessions, MOST_SESSIONS,
    NativeSessionDetails as _, QueryMemory,
};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner, CollectionBudget, CollectionStop, SourceShutdown};
use std::collections::BTreeSet;

#[tokio::test]
async fn mars_retains_each_exact_current_request_connection_without_a_representative_session_row() {
    let a = replace(
        &census_row(42, Some(0), "Running"),
        &[("session_database_id", Val::Int(4)), ("session_database_name", Val::Text("session-default".into()))],
    );
    let b = replace(
        &a,
        &[
            ("request_id", Val::Int(1)),
            ("request_connection_id", Val::Text("b8a44410-5033-4db1-9e90-79354ab31702".into())),
        ],
    );
    let mut reader = baseline_reader(vec![a, b]);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    let rows = &frame.rows;
    assert_eq!(reader.query_count(), 4);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].key.session, rows[1].key.session);
    assert_ne!(rows[0].key.request, rows[1].key.request);
    let ids = rows
        .iter()
        .map(|row| {
            let native = row.session_context.as_ref().unwrap().native.as_deref().unwrap();
            assert_eq!(native.session_database_id.as_deref(), Some("4"));
            assert_eq!(native.session_database_name.as_deref(), Some("session-default"));
            assert_eq!(native.request_database_id.as_deref(), Some("7"));
            native.request_connection_id.as_deref().unwrap()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), 2);
    assert!(NativeActivityIndex::new(rows.iter()).is_ok());
}

/// What a poll makes of one session that both of its statements see.
fn polled(row: &NativeRow) -> culprit_model::Result<ActivityRecord> {
    let roster = Roster::read(&roster::fixture::of(std::slice::from_ref(row)), true)?;
    let rows = roster.choose(1).rows(std::slice::from_ref(row))?;
    let [(row, presence)] = rows.as_slice() else { panic!("{} sessions", rows.len()) };
    Ok(rows::polled(row, presence, crate::test_support::engine())?.unwrap())
}

fn native(row: &NativeRow) -> MssqlSessionContext {
    *polled(row).unwrap().facts.session_context.unwrap().native.unwrap()
}

#[test]
fn a_running_request_keeps_its_transaction_and_what_names_its_statement() {
    let row = replace(
        &census_row(42, Some(0), "Running"),
        &[
            ("request_transaction_id", Val::Int(9_007_199_254_740_993)),
            ("transaction_id", Val::Int(9_007_199_254_740_993)),
            ("transaction_start", Val::Text("2020-01-01T07:58:30.1233333".into())),
            ("transaction_opened_by_user", Val::Bool(false)),
            ("transaction_log_bytes", Val::Int(3_145_728)),
            ("request_nest_level", Val::Int(2)),
            ("request_statement_handle", Val::Text("0900AB".into())),
            ("request_statement_context", Val::Int(7)),
            ("request_plan_hash", Val::Text("0123456789ABCDEF".into())),
            ("request_plan_handle", Val::Text("0600AB".into())),
            ("request_reserved_pages", Val::Int(4)),
        ],
    );
    let read = native(&row);
    assert_eq!(
        read.request,
        Some(MssqlRequestExecution {
            transaction_id: Some("9007199254740993".into()),
            nest_level: Some("2".into()),
            statement_handle: Some("0900AB".into()),
            statement_context: Some("7".into()),
            plan_hash: Some("0123456789ABCDEF".into()),
            plan_handle: Some("0600AB".into()),
            query_memory: Some(vec![QueryMemory { queue: None, reserved_bytes: Counter::new(4 * 8_192) }]),
        })
    );
    assert_eq!(
        read.transaction,
        Some(MssqlSessionTransaction {
            id: "9007199254740993".into(),
            began_without_offset: Some("2020-01-01T07:58:30.1233333".into()),
            opened_by_user: Some(false),
            log_bytes: Some(Counter::new(3_145_728)),
        })
    );
}

/// The server opens a transaction for a statement that runs outside of any other. What it wrote is then all of that one.
#[test]
fn the_log_of_a_transaction_belongs_to_the_statement_only_if_it_has_no_other() {
    let log = |own: bool, current: i64, bytes: Val| {
        let row = replace(
            &census_row(42, Some(0), "Running"),
            &[
                ("request_transaction_id", Val::Int(current)),
                ("transaction_id", Val::Int(77)),
                ("transaction_opened_by_user", Val::Bool(!own)),
                ("transaction_log_bytes", bytes),
            ],
        );
        native(&row).transaction_log().map(|log| (log.bytes.get(), log.of_current_statement))
    };
    assert_eq!(log(true, 77, Val::Int(5)), Some((5, true)));
    assert_eq!(log(false, 77, Val::Int(5)), Some((5, false)), "an earlier statement of it can have written that");
    assert_eq!(log(true, 78, Val::Int(5)), Some((5, false)), "the statement runs in another one");
    assert_eq!(log(true, 77, Val::Int(0)), Some((0, true)));
}

#[test]
fn a_request_without_a_named_statement_or_an_open_transaction_says_neither() {
    // WAITFOR has no handle, and a SELECT without BEGIN TRANSACTION isn't in sys.dm_tran_session_transactions.
    let row = replace(
        &census_row(42, Some(0), "Running"),
        &[("transaction_id", Val::Null), ("transaction_start", Val::Null), ("transaction_opened_by_user", Val::Null)],
    );
    let read = native(&row);
    let request = read.request.unwrap();
    assert_eq!(request.transaction_id.as_deref(), Some("123"));
    assert!(request.statement_handle.is_none() && request.statement_context.is_none() && request.plan_hash.is_none());
    assert!(read.transaction.is_none());
}

#[test]
fn an_idle_session_keeps_its_open_transaction_and_has_no_request() {
    let row = replace(
        &census_row(55, None, "Sleeping"),
        &[
            ("open_transaction_count", Val::Int(1)),
            ("transaction_id", Val::Int(77)),
            ("transaction_start", Val::Text("2020-01-01T07:30:00".into())),
            ("transaction_opened_by_user", Val::Bool(true)),
        ],
    );
    let read = native(&row);
    assert!(read.request.is_none());
    assert_eq!(read.transaction.as_ref().map(|open| (open.id.as_str(), open.opened_by_user)), Some(("77", Some(true))));
}

/// The initial read of the source decides which columns the poll may ask for.
async fn poll_of(major: i64) -> (String, bool) {
    let version = |row: &NativeRow| replace(row, &[("major", Val::Int(major))]);
    let platform = replace(&crate::instance::fixture::metadata(), &[("major", Val::Text(major.to_string()))]);
    let source = version(&crate::activity::reads::held::database_context::fixture::row(3));
    let sample = version(&replace(&census_row(42, Some(0), "Running"), &[("edition", Val::Int(3))]));
    let replies =
        vec![Ok(vec![platform]), Ok(vec![crate::instance::fixture::epoch(100)]), Ok(vec![source]), Ok(vec![sample])];
    let mut reader = reader(replies, IdentityDetail::Endpoint);
    let context = crate::activity::reads::held::database_context::initial(&mut reader).await.unwrap();
    assert_eq!(i64::from(context.activity.major), major);
    let baseline = reader.observe_census_baseline().await.unwrap();
    (reader.session().calls.last().unwrap().sql.clone(), baseline.frame.records.len() == 1)
}

#[tokio::test]
async fn an_old_server_is_never_asked_for_columns_that_it_lacks() {
    let (query, sampled) = poll_of(11).await;
    assert!(sampled);
    assert!(!query.contains("r.statement_sql_handle") && !query.contains("r.statement_context_id"), "{query}");
    assert!(query.contains("CAST(NULL AS varchar(128)) AS request_statement_handle"));
    assert!(query.contains("r.transaction_id AS request_transaction_id"));
    for major in [12, 16] {
        let (query, sampled) = poll_of(major).await;
        assert!(sampled);
        assert!(query.contains("CONVERT(varchar(128),r.statement_sql_handle,2) AS request_statement_handle"));
        assert!(query.contains("r.statement_context_id AS request_statement_context"));
    }
}

/// One bad number doesn't cost the poll its other sessions, or this session its other facts.
#[tokio::test]
async fn a_reserved_memory_that_can_not_be_right_is_only_missing() {
    let reserved = |id, value| replace(&census_row(id, Some(0), "Running"), &[("request_reserved_pages", value)]);
    let rows = [reserved(42, Val::Int(-1)), reserved(43, Val::Int(0)), reserved(44, Val::Null)];
    let mut reader = baseline_reader([&rows[..], &[census_row(45, None, "Sleeping")]].concat());
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    let known: Vec<_> = frame.rows.iter().map(|row| row.session_context.reserved_memory()).collect();
    assert_eq!(known, [None, Some(Counter::new(0)), None, None]);
    assert_eq!(frame.snapshot.coverage.unread_counts, [crate::row::lacks("request_reserved_pages", 1)]);
}

/// Without this handle nobody finds the plan of a request that its client gave up on.
#[test]
fn a_poll_asks_for_the_plan_handle_of_long_requests_alone() {
    for statement_names in [true, false] {
        let columns = crate::activity::reads::session_context::columns(statement_names);
        let (before, after) = columns.split_once(" END AS request_plan_handle").unwrap();
        assert!(before.ends_with("CASE WHEN r.total_elapsed_time>=10000 THEN CONVERT(varchar(128),r.plan_handle,2)"));
        assert!(!after.contains("plan_handle"));
    }
}

#[test]
fn a_request_with_an_impossible_identity_is_refused() {
    for (column, value) in [
        ("request_transaction_id", Val::Int(-1)),
        ("request_statement_handle", Val::Text("0900A".into())),
        ("request_statement_handle", Val::Text("0900AG".into())),
        ("request_statement_handle", Val::Text("0x0900AB".into())),
        ("request_statement_handle", Val::Text("AB".repeat(65))),
        ("request_plan_hash", Val::Text("0123456789ABCDEF01".into())),
        ("request_plan_handle", Val::Text("0600A".into())),
        ("request_plan_handle", Val::Text("0x0600AB".into())),
    ] {
        let row = replace(&census_row(42, Some(0), "Running"), &[(column, value)]);
        assert!(polled(&row).is_err(), "{column}");
    }
}

#[tokio::test]
async fn prelogin_sentinels_and_malformed_details_cannot_authorize_current_request_work() {
    let row =
        replace(&census_row(55, None, "Dormant"), &[("session_generation", Val::Text("1900-01-01T00:00:00".into()))]);
    let mut reader = reader(vec![Ok(vec![row])], IdentityDetail::Endpoint);
    let frame = reader
        .observe_baseline()
        .await
        .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
        .unwrap();
    let point = &frame.records[0];
    assert!(!point.can_identify_session());
    assert!(frame.sql_context_keys().is_empty());
    assert!(point.facts.idle && point.facts.key.request.is_none());
    assert!(point.facts.session_context.as_ref().unwrap().login_age_ms.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    for (column, value) in [
        ("client_version", Val::Float(1.5)),
        ("request_connection_id", Val::Text("foreign-not-native-guid".into())),
        ("session_context_collected", Val::Null),
    ] {
        let row = replace(&census_row(42, Some(0), "Running"), &[(column, value)]);
        let mut reader = crate::activity::reads::held::fixture::reader(vec![Ok(vec![row])], IdentityDetail::Endpoint);
        assert_eq!(
            CollectionStop::from_error(
                &reader
                    .observe_baseline()
                    .await
                    .and_then(crate::activity::reads::held::ActivityBaseline::into_complete)
                    .err()
                    .unwrap()
            ),
            CollectionStop::InvalidPage
        );
        assert_eq!(reader.query_count(), 2);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn limits_keep_whoever_holds_others_up_and_explicit_original_population_gaps() {
    let mut reader = baseline_reader(vec![census_row(42, Some(0), "Running"), census_row(55, None, "Sleeping")]);
    reader.fixture_options_mut().budget.max_snapshot_rows = 1;
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.snapshot.native_rows, 2);
    assert_eq!(frame.snapshot.observations, 1);
    assert!(!frame.snapshot.coverage.complete_scope);
    assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(frame.rows[0].key.session.id, "55");
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text")));
    assert!(crate::statement_texts::query().contains("c.most_recent_session_id=s.session_id"));
}

/// A login with rights in one database sees every session of it. Of a blocker elsewhere SQL Server names only the
/// number, and the poll still shows when nobody waits any more.
#[tokio::test]
async fn a_poll_is_complete_for_its_database_although_a_blocker_is_out_of_sight() {
    let hidden = [("blocking_session_id", Val::Int(77)), ("blocker_generation", Val::Null)];
    let waits = replace(&census_row(42, Some(0), "Running"), &hidden);
    let none = [("wait_type", Val::Null), ("wait_ms", Val::Null), ("wait_resource", Val::Null)];
    let runs_on = replace(&replace(&waits, &none), &[("blocking_session_id", Val::Int(0))]);
    let owner = ActivityWaitOwner::Session { id: "77".into(), generation: None };
    for (row, waiting, owners) in [(waits, Some(true), vec![owner]), (runs_on, None, vec![])] {
        let mut reader = baseline_reader(vec![row]);
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        assert!(frame.snapshot.coverage.fully_observed() && frame.snapshot.epoch.is_some());
        assert!(frame.snapshot.scope == MeasurementScope::Database && frame.context.partition.is_qualified());
        let [row] = frame.rows.as_slice() else { panic!("one session") };
        assert_eq!((row.waiting_on_lock, row.blocking_status), (waiting, ActivityBlockingStatus::Known));
        assert_eq!(row.wait.as_ref().map_or(vec![], |wait| wait.owners.clone()), owners);
        assert!(row.session_context.as_ref().unwrap().has_session_generation_authority(&row.key));
    }
}

/// The details of a poll have no request of another database, so only the first statement knows that this blocker waits too.
#[tokio::test]
async fn a_blocker_that_waits_in_another_database_is_not_said_to_wait_for_nobody() {
    let waits_for = |session, blocker| {
        replace(&census_row(session, Some(0), "running"), &[("blocking_session_id", Val::Int(blocker))])
    };
    let elsewhere = [("scope_basis", Val::Int(6)), ("session_database_id", Val::Int(9))];
    let by_now = replace(
        &census_row(55, None, "running"),
        &[
            ("session_database_id", Val::Int(9)),
            ("session_database_name", Val::Text("warehouse".into())),
            ("session_database", Val::Text("warehouse".into())),
        ],
    );
    let none = [("wait_type", Val::Null), ("wait_ms", Val::Null)];
    let waits = waits_for(55, 77);
    for (blocker, status) in [
        (waits, ActivityBlockingStatus::Unknown),
        (replace(&waits_for(55, 0), &none), ActivityBlockingStatus::Known),
        (replace(&waits_for(55, 55), &[("wait_type", Val::Text("CXPACKET".into()))]), ActivityBlockingStatus::Known),
    ] {
        let list = roster::fixture::of(&[waits_for(42, 55), replace(&blocker, &elsewhere)]);
        let mut reader = reader_of_moments(vec![vec![list], vec![waits_for(42, 55), by_now.clone()]]);
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        let blocker = frame.rows.iter().find(|row| row.key.session.id == "55").unwrap();
        assert_eq!((blocker.blocking_status, blocker.idle), (status, false));
        assert_eq!(blocker.database.as_deref(), Some("warehouse"));
    }
}

/// The job of change data capture runs for as long as SQL Server Agent does, and is in `WAITFOR` nearly all the time.
#[tokio::test]
async fn a_request_in_a_waitfor_of_its_own_pauses_and_waits_for_nobody() {
    let waits = |wait: &str| replace(&census_row(42, Some(0), "suspended"), &[("wait_type", Val::Text(wait.into()))]);
    for (wait, pauses) in [("WAITFOR", true), ("BROKER_RECEIVE_WAITFOR", true), ("WRITELOG", false)] {
        let mut reader = baseline_reader(vec![waits(wait)]);
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        let [row] = frame.rows.as_slice() else { panic!("one session") };
        assert_eq!((row.is_pausing(), row.waiting_on_lock), (pauses, None), "{wait}");
    }
}

/// Culprit picks the sessions from everybody on the server, so the second statement returns only those.
#[tokio::test]
async fn a_poll_that_is_cut_off_keeps_blockers_and_their_waiters_and_counts_the_rest() {
    let blocker = census_row(55, None, "Sleeping");
    let waiter = replace(&census_row(42, Some(0), "suspended"), &[("blocking_session_id", Val::Int(55))]);
    let rows = [census_row(41, Some(0), "Running"), waiter, blocker];
    let without_a_wait = [("wait_type", Val::Null), ("wait_ms", Val::Null), ("blocking_session_id", Val::Int(0))];
    let rows = [replace(&rows[0], &without_a_wait), rows[1].clone(), rows[2].clone()];
    let taking = |most: u32| {
        let mut reader = baseline_reader(rows.to_vec());
        reader.fixture_options_mut().budget.max_snapshot_rows = most;
        reader
    };
    let mut reader = taking(2);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.snapshot.cut_off(), Some((2, 3)));
    assert!(!frame.snapshot.coverage.complete_scope);
    let counted =
        CountedSessions { waiting_for_lock: None, waiting: Some(1), running: Some(2), idle_in_transaction: Some(0) };
    assert_eq!(frame.snapshot.counted, counted);
    assert_eq!(frame.rows.iter().map(|row| row.key.session.id.as_str()).collect::<Vec<_>>(), ["42", "55"]);
    // The collector saves such a poll, and refuses one that doesn't say that it stopped at its limit.
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, 2);
    let budget = reader.fixture_options_mut().budget.clone();
    frame.snapshot.matches_census(&source, &budget).unwrap();
    let mut silent = frame.snapshot.clone();
    silent.coverage.stopped = None;
    assert!(silent.matches_census(&source, &budget).is_err());
    let whole = crate::activity::reads::held::census::capture(&mut taking(3), None).await.unwrap();
    assert_eq!((whole.snapshot.cut_off(), whole.snapshot.native_rows), (None, 3));
}

/// The numbers of the sessions are against their importance, so a poll that takes them in that order fails here.
#[tokio::test]
async fn a_poll_of_1500_sessions_keeps_everybody_that_matters_and_says_how_many_are_missing() {
    const EVERYBODY: i64 = 1_500;
    const HEAD: i64 = 9_000;
    let long_name = || Val::Text("W".repeat(128));
    // Everybody waits for the head, or each one for the one before it.
    let crowd = |waiting: i64, in_a_row: bool| {
        let session = |id: i64, (blocker, wait, wait_ms): (i64, Val, i64), elapsed_ms: i64| {
            let request = [
                ("blocking_session_id", Val::Int(blocker)),
                ("wait_type", wait),
                ("wait_ms", Val::Int(wait_ms)),
                ("elapsed_ms", Val::Int(elapsed_ms)),
                ("open_transaction_count", Val::Int(0)),
                ("transaction_id", Val::Null),
                ("transaction_start", Val::Null),
            ];
            let names = ["program_name", "login_name", "host_name"].map(|name| (name, long_name()));
            replace(&replace(&census_row(id, Some(0), "running"), &request), &names)
        };
        let lock = || Val::Text("LCK_M_X".into());
        let memory = || Val::Text("RESOURCE_SEMAPHORE".into());
        let holds = [("open_transaction_count", Val::Int(1)), ("transaction_id", Val::Int(123))];
        let holds = [
            holds,
            [("transaction_start", Val::Text("2020-01-01T07:58:30".into())), ("state", Val::Text("sleeping".into()))],
        ];
        let mut rows = vec![replace(&census_row(HEAD, None, "sleeping"), &holds.concat())];
        let holder = |id| if in_a_row && id > 1 { id - 1 } else { HEAD };
        rows.extend((1..=waiting).map(|id| session(id, (holder(id), lock(), 60_000 + id), 90_000)));
        rows.extend((8_000..8_040).map(|id| session(id, (0, memory(), 100), 100)));
        rows.extend((8_100..8_120).map(|id| session(id, (0, Val::Null, 0), 7_200_000)));
        let others = EVERYBODY - rows.len() as i64;
        rows.extend((5_000..5_000 + others).map(|id| session(id, (0, Val::Null, 0), 50)));
        rows
    };
    // The head, 40 that wait for memory and 50 that run keep their places. A row of 1,400 blockers leaves no other place.
    for (waiting, in_a_row, in_the_list) in
        [(700, true, 700), (700, false, 700), (1_400, false, 1_000 - 1 - 40 - 50), (1_400, true, 1_000 - 1)]
    {
        let mut reader = baseline_reader(crowd(waiting, in_a_row));
        reader.fixture_options_mut().budget = census_budget(&CollectionBudget::upper_limits());
        let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
        assert_eq!(frame.snapshot.cut_off(), Some((MOST_SESSIONS, EVERYBODY as u32)));
        let shown: BTreeSet<i64> = frame.rows.iter().map(|row| row.key.session.id.parse().unwrap()).collect();
        assert_eq!(shown.len(), MOST_SESSIONS as usize);
        assert!(shown.contains(&HEAD));
        let others = (8_000..8_040).chain(8_100..8_120).filter(|id| shown.contains(id)).count();
        assert_eq!(others, if in_the_list == 999 { 0 } else { 60 }, "{waiting} wait for a lock");
        assert_eq!(shown.range(1..=waiting).count(), in_the_list);
        assert_eq!(frame.snapshot.counted.waiting, Some(waiting as u32 + 40));
        assert_eq!(frame.snapshot.counted.running, Some(EVERYBODY as u32 - 1));
        // The longest names that SQL Server allows. A collector refuses an answer that is larger than a page.
        let bytes = serde_json::to_vec(&frame.rows).unwrap().len();
        println!("{} rows take {bytes} bytes", shown.len());
        assert!(bytes < CollectionBudget::default().page_bytes as usize, "{bytes} bytes");
    }
}

/// A statement that ran out of time isn't followed by another one, and neither is one that the server refused. Only the
/// next poll asks again.
#[tokio::test]
async fn a_poll_ends_with_the_statement_that_failed() {
    let rows = vec![census_row(42, Some(0), "Running")];
    let failures: [fn() -> ReadError; 4] = [
        || ReadError::Stopped(CollectionStop::TimedOut),
        || ReadError::Stopped(CollectionStop::Cancelled),
        || refusal(culprit_model::ErrorCode::QueryFailed, 208),
        || refusal(culprit_model::ErrorCode::PermissionDenied, 300),
    ];
    for failure in failures {
        let everybody = Ok(vec![roster::fixture::of(&rows)]);
        for (replies, sent) in
            [(vec![Err(failure()), Ok(rows.clone())], 1), (vec![everybody, Err(failure()), Ok(rows.clone())], 2)]
        {
            let mut reader = reader(replies, IdentityDetail::Endpoint);
            assert!(reader.observe_census_baseline().await.is_err());
            assert_eq!(reader.query_count(), sent);
        }
    }
}

/// The number of the session belongs to somebody else when the second statement looks at it.
#[tokio::test]
async fn a_session_that_ended_between_the_two_statements_stays_without_the_sql_of_the_next_one() {
    let blocker = census_row(55, None, "Sleeping");
    let waiter = replace(&census_row(42, Some(0), "suspended"), &[("blocking_session_id", Val::Int(55))]);
    let everybody = roster::fixture::of(&[waiter.clone(), blocker.clone()]);
    let later = [("session_generation", Val::Text("2020-01-01T08:00:00.0100000".into()))];
    let of_somebody_else = replace(&census_row(55, Some(0), "Running"), &later);
    let replies = vec![Ok(vec![everybody]), Ok(vec![waiter, of_somebody_else])];
    let mut reader = reader(replies, IdentityDetail::Endpoint);
    let frame = reader.observe_census_baseline().await.unwrap().into_complete().unwrap();
    let [blocker, waiter] = frame.records.as_slice() else { panic!("both sessions") };
    let ActivityWaitOwner::Session { id, generation } = &waiter.facts.wait.as_ref().unwrap().owners[0] else {
        panic!()
    };
    assert_eq!((id, generation.as_ref()), (&blocker.facts.key.session.id, Some(&blocker.facts.key.session.generation)));
    assert!(blocker.facts.idle && blocker.current_locator().is_none() && blocker.previous_locator.is_none());
    assert!(blocker.facts.client.as_ref().unwrap().user.is_none() && blocker.facts.session_counters.cpu_ms.is_none());
    assert_eq!(blocker.facts.open_transactions, Some(0));
    let text = |record: &ActivityRecord| record.clone().into_redacted_point().statement;
    let moved_on = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn };
    assert_eq!((text(blocker), text(waiter) == text(blocker)), (moved_on, false));
}

/// The one that others wait for has begun something else, and waits by now itself. The poll doesn't show that request, so
/// nobody may read its row as the end of the chain.
#[tokio::test]
async fn a_blocker_that_waits_by_now_is_not_said_to_wait_for_nobody() {
    let idle = census_row(55, None, "Sleeping");
    let waiter = replace(&census_row(42, Some(0), "suspended"), &[("blocking_session_id", Val::Int(55))]);
    let runs = |waits_for| {
        let waits = [("wait_type", Val::Null), ("wait_ms", Val::Null), ("blocking_session_id", Val::Int(waits_for))];
        replace(&census_row(55, Some(0), "Running"), &waits)
    };
    for (waits_for, status) in [(77, ActivityBlockingStatus::Unknown), (0, ActivityBlockingStatus::Known)] {
        let everybody = roster::fixture::of(&[waiter.clone(), idle.clone()]);
        let replies = vec![Ok(vec![everybody]), Ok(vec![waiter.clone(), runs(waits_for)])];
        let mut reader = reader(replies, IdentityDetail::Endpoint);
        let frame = reader.observe_census_baseline().await.unwrap().into_complete().unwrap();
        let blocker = &frame.records[0].facts;
        assert_eq!((blocker.key.session.id.as_str(), blocker.key.request.is_none()), ("55", true));
        assert_eq!((blocker.blocking_status, blocker.idle), (status, waits_for == 0));
    }
}

#[test]
fn current_request_database_context_survives_an_unavailable_sql_locator_and_different_session_database() {
    for (request_database, expected) in [(Val::Int(7), Some("7")), (Val::Int(0), Some("0")), (Val::Null, None)] {
        let row = replace(
            &census_row(42, Some(0), "Running"),
            &[
                ("session_database_id", Val::Int(4)),
                ("session_database_name", Val::Text("session-default".into())),
                ("request_database_id", request_database),
                ("sql_handle", Val::Null),
            ],
        );
        let record = polled(&row).unwrap();
        assert!(record.current_locator().is_none());
        assert!(record.facts.statement_identity.is_none());
        let native = record.facts.session_context.as_ref().unwrap().native.as_deref().unwrap();
        assert_eq!(native.session_database_id.as_deref(), Some("4"));
        assert_eq!(native.session_database_name.as_deref(), Some("session-default"));
        assert_eq!(native.request_database_id.as_deref(), expected);
    }
    let sql = sql::chosen_sessions(IdentityDetail::Endpoint, sql::RequestFields::COMMON);
    assert!(sql.contains("s.database_id AS session_database_id"));
    assert!(sql.contains("CASE WHEN s.database_id>0 THEN DB_NAME(s.database_id) END AS session_database_name"));
    assert!(sql.contains("r.database_id AS request_database_id"));
}

#[test]
fn null_zero_and_hidden_native_session_database_names_are_retained_without_request_or_target_fallback() {
    for (id, expected) in [(Val::Null, None), (Val::Int(0), Some("0")), (Val::Int(7), Some("7"))] {
        let row = replace(
            &census_row(55, None, "Sleeping"),
            &[("session_database_id", id), ("session_database_name", Val::Null)],
        );
        let record = polled(&row).unwrap();
        let native = record.facts.session_context.as_ref().unwrap().native.as_deref().unwrap();
        assert_eq!(native.session_database_id.as_deref(), expected);
        assert!(native.session_database_name.is_none());
        assert!(native.request_database_id.is_none());
        assert!(record.current_locator().is_none());
        assert_eq!(
            record.facts.database,
            Some("shop".into()),
            "existing display context cannot fill an independent native field"
        );
    }
}

#[test]
fn malformed_or_incoherent_native_database_metadata_is_rejected_by_the_same_decoder() {
    for changes in [
        vec![("session_database_id", Val::Int(-1))],
        vec![("session_database_id", Val::Int(32768))],
        vec![("session_database_id", Val::Float(7.5))],
        vec![("session_database_id", Val::Null)],
        vec![("session_database_id", Val::Int(0))],
        vec![("request_database_id", Val::Int(7))],
    ] {
        let row = replace(&census_row(55, None, "Sleeping"), &changes);
        assert!(polled(&row).is_err());
    }
}

fn with_connection(row: &NativeRow) -> NativeRow {
    let columns = row.columns().map(|(name, value)| (name, value.clone()));
    NativeRow::new(columns.chain([
        ("idle_connection_scope", Val::Bool(true)),
        ("idle_connection_visibility", Val::Bool(true)),
        ("idle_connection_id", Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into())),
        ("idle_connected_without_offset", Val::Text("2019-01-01T00:00:00".into())),
    ]))
}
fn connection(row: &MssqlActivityPoint) -> Option<&MssqlIdleSessionConnection> {
    row.session_context.as_deref()?.native.as_deref()?.idle_connection.as_ref()
}
#[tokio::test]
async fn a_census_names_the_connection_of_an_idle_session_and_a_live_view_never_asks_for_it() {
    let mut source = baseline_reader(vec![with_connection(&census_row(55, None, "Sleeping"))]);
    let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
    assert!(matches!(connection(&frame.rows[0]), Some(MssqlIdleSessionConnection::Observed { .. })));
    assert!(frame.rows[0].idle && frame.rows[0].key.request.is_none() && frame.rows[0].statement_identity.is_none());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(!roster::query(None).contains("sys.dm_exec_connections"));
}
/// A request names its own connection, and one in another database is a request, too.
#[test]
fn only_a_session_without_any_request_gets_the_connection_of_an_idle_one() {
    let idle = polled(&with_connection(&census_row(55, None, "Sleeping"))).unwrap();
    assert!(connection(&idle.facts).is_some());
    let elsewhere = replace(
        &with_connection(&census_row(55, None, "Running")),
        &[("no_current_request", Val::Int(0)), ("state", Val::Text("running".into()))],
    );
    let elsewhere = polled(&elsewhere).unwrap();
    assert!(elsewhere.facts.key.request.is_none() && !elsewhere.facts.idle);
    assert!(connection(&elsewhere.facts).is_none() && elsewhere.current_locator().is_none());
    let running = polled(&with_connection(&census_row(55, Some(1), "Running"))).unwrap();
    assert!(connection(&running.facts).is_none());
    // A session that hasn't signed in yet.
    let connects =
        replace(&census_row(55, None, "Dormant"), &[("session_generation", Val::Text("1900-01-01T00:00:00".into()))]);
    assert!(connection(&polled(&with_connection(&connects)).unwrap().facts).is_none());
}

#[tokio::test]
async fn same_census_reader_retains_unrelated_idle_pool_sessions_and_native_completion_age_without_sql_enrichment() {
    let idle = census_row(55, None, "Sleeping");
    let mut reader = reader(vec![Ok(vec![idle])], IdentityDetail::Endpoint);
    let baseline = reader.observe_census_baseline().await.unwrap();
    assert_eq!(reader.query_count(), 2);
    let [row] = baseline.frame.records.as_slice() else { panic!("one observed idle user session") };
    assert!(row.facts.idle && row.facts.key.request.is_none());
    assert_eq!(row.facts.open_transactions, Some(0));
    assert!(row.facts.wait.is_none());
    let context = row.facts.session_context.as_deref().unwrap();
    assert_eq!(context.last_request_end_age_ms, Some(culprit_model::Counter::new(60_000)));
    assert_eq!(row.facts.session_counters.physical_reads, Some(culprit_model::Counter::new(100)));
    assert_eq!(row.facts.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    let [everybody, chosen] = reader.session().calls.as_slice() else { panic!("two statements") };
    let scope = SqlParameter::Integer(1);
    assert_eq!((everybody.limit, everybody.parameters.as_slice()), (1, std::slice::from_ref(&scope)));
    // The numbers of the sessions travel as a parameter, never as a part of the statement.
    let whom = SqlParameter::Text(format!("{}1", "0".repeat(54)));
    assert_eq!((chosen.limit, chosen.parameters.as_slice()), (1_000, &[SqlParameter::Integer(1_000), scope, whom][..]));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.query_count(), 2);
}

#[test]
fn a_backup_is_maintenance_by_its_command_also_without_its_text_and_in_the_archive() {
    for (command, is_maintenance) in [("BACKUP DATABASE", true), ("SELECT", false)] {
        let row = replace(&census_row(42, Some(0), "Running"), &[("command", Val::Text(command.into()))]);
        let mut point = polled(&row).unwrap().into_redacted_point();
        assert!(!point.statement.is_available());
        assert_eq!(point.is_maintenance(), is_maintenance, "{command}");
        point.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar);
        assert_eq!(point.is_maintenance(), is_maintenance, "{command} in the archive");
    }
}
