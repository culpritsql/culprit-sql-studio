use super::test_support::{consumers, in_transaction, metadata, row, row_with};
use super::*;
use crate::innodb_transactions::lists::InnodbLists;
use crate::{
    grants::{Grants, test_support::login},
    reads::{Flavor, testing::Read},
};
use culprit_model::{Error, SourceState};
use culprit_protocol::ActivityBlockingStatus;

/// A poll that knows nothing of the ones before it.
async fn observe(reader: &mut Read, meta: &metadata::Metadata, budget: &CollectionBudget) -> Result<Frame> {
    super::observe(reader, meta, budget, &mut EarlierPolls::default()).await
}

fn decode_point(row: &Rec, database: &str) -> MysqlActivityPoint {
    decode(row, database, true).unwrap().unwrap()
}

#[test]
fn baseline_keeps_ordinary_sessions_and_short_native_requests_without_owner_or_sql_walks() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row(1, "Query", true), row(2, "Sleep", false)])]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        assert_eq!(frame.observations.len(), 2);
        assert!(frame.coverage.complete_scope);
        let active = &frame.observations[0];
        assert_eq!(active.elapsed_ms, Some(culprit_model::Counter::new(10)));
        assert!(active.statement_identity.is_some());
        assert!(active.open_transactions.is_none());
        assert_eq!(active.blocking_status, ActivityBlockingStatus::Unknown);
        assert!(matches!(
            active.statement,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
        ));
        let idle = &frame.observations[1];
        assert!(idle.idle && idle.key.request.is_none() && idle.statement_identity.is_none());
        assert!(idle.open_transactions.is_none());
        assert_eq!(reader.queries.len(), 2);
        let sql = &reader.queries[1].0;
        let database = "t.PROCESSLIST_DB=CAST('shop' AS BINARY)";
        assert!(sql.contains(database) && sql.find(database) < sql.rfind("LIMIT"));
        assert!(reader.queries[1].1.is_empty(), "a statement with values costs two queries");
        assert!(reader.queries.iter().all(|(sql, _, _)| !sql.to_lowercase().contains("sql_text")
            && !sql.contains("data_lock")
            && !sql.contains("INNODB_LOCK")));
    });
}

#[test]
fn missing_native_current_statement_stays_session_context_with_partial_coverage() {
    crate::reads::testing::complete(async {
        for enabled in [false, true] {
            let runs_for_long = row_with(1, "Query", false, &[("seconds", 40u64.into())]);
            let mut reader = Read::with(vec![Ok(consumers(enabled)), Ok(vec![runs_for_long])]);
            let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
            assert_eq!(frame.observations.len(), 1);
            let row = frame.observations.into_iter().next().unwrap();
            assert!(!row.idle);
            assert!(row.key.request.is_none() && row.statement_identity.is_none() && row.elapsed_ms.is_none());
            assert!(row.request_counters.is_none() && row.open_transactions.is_none());
            assert!(row.waiting_on_lock.is_none());
            assert!(!frame.coverage.complete_scope);
            assert_eq!(frame.coverage.state, culprit_model::SourceState::Partial);
        }
    });
}

/// Seen on MySQL 8.0 with eight sessions that ran short statements: one of 33 rows had no statement any more.
#[test]
fn a_statement_that_ends_between_the_two_lists_of_the_server_leaves_the_poll_complete() {
    let ended = |changes: &[(&str, Value)]| row_with(2, "Query", false, changes);
    let waits = ("state", Value::from("Waiting for table metadata lock"));
    crate::reads::testing::complete(async {
        for (recorded, row, is_complete) in [
            (true, ended(&[]), true),
            (true, ended(&[("seconds", 1u64.into())]), true),
            // The first statement of a new session.
            (true, ended(&[("event_id", Value::Null), ("end_event_id", Value::Null)]), true),
            (true, ended(&[("seconds", 2u64.into())]), false),
            (true, ended(&[("instrumented", "NO".into())]), false),
            (true, ended(&[waits]), false),
            (false, ended(&[]), false),
        ] {
            let mut reader = Read::with(vec![Ok(consumers(recorded)), Ok(vec![self::row(1, "Sleep", false), row])]);
            let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
            assert_eq!(frame.coverage.fully_observed(), is_complete, "{:?}", frame.observations[1]);
            assert!(!frame.observations[1].idle && frame.observations[1].key.request.is_none());
        }
    });
}

#[test]
fn a_forty_second_metadata_lock_point_survives_without_owner_or_sql_investigation() {
    crate::reads::testing::complete(async {
        let native = row_with(
            1,
            "Query",
            true,
            &[
                ("state", Value::from("Waiting for table metadata lock")),
                ("seconds", Value::from(40u64)),
                ("elapsed_ps", Value::from(40_000_000_000_000u64)),
            ],
        );
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![native])]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        let row = frame.observations.into_iter().next().unwrap();
        assert_eq!(row.waiting_on_lock, Some(true));
        assert_eq!(row.elapsed_ms, Some(culprit_model::Counter::new(40_000)));
        assert_eq!(row.wait.as_ref().unwrap().elapsed_ms, Some(culprit_model::Counter::new(40_000)));
        assert_eq!(row.wait.as_ref().unwrap().native_type.as_deref(), Some("Waiting for table metadata lock"));
        let wait = row.wait.as_ref().unwrap();
        assert!(wait.owners.is_empty() && wait.resources.is_none() && wait.identified_resources.is_empty());
        assert_eq!(row.request_counters, Some(culprit_protocol::activity::ActivityCounters::default()));
        assert_eq!(row.session_counters, culprit_protocol::activity::ActivityCounters::default());
        assert_eq!(row.blocking_status, ActivityBlockingStatus::Unknown);
        assert!(row.statement_identity.is_some());
        assert!(matches!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
        assert_eq!(reader.queries.len(), 2);
        assert!(reader.queries.iter().all(|(sql, _, _)| !sql.to_lowercase().contains("sql_text")
            && !sql.contains("data_lock")
            && !sql.contains("INNODB_LOCK")));
    });
}

#[test]
fn a_metadata_lock_without_a_valid_current_event_stays_unknown_and_partial() {
    crate::reads::testing::complete(async {
        for (enabled, current) in [(false, true), (true, false)] {
            let native = row_with(
                1,
                "Query",
                current,
                &[("state", Value::from("Waiting for table metadata lock")), ("seconds", Value::from(40u64))],
            );
            let mut reader = Read::with(vec![Ok(consumers(enabled)), Ok(vec![native])]);
            let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
            let row = frame.observations.into_iter().next().unwrap();
            assert!(row.waiting_on_lock.is_none());
            assert!(row.key.request.is_none() && row.statement_identity.is_none());
            assert!(row.wait.is_some(), "retain the unqualified native session status");
            assert_eq!(frame.coverage.state, culprit_model::SourceState::Partial);
            assert!(!frame.coverage.complete_scope);
            assert_eq!(reader.queries.len(), 2);
        }
    });
}

#[test]
fn only_authoritative_native_status_or_already_read_owners_establish_a_lock_positive() {
    assert_eq!(waiting_on_lock(Some("updating"), true), Some(true));
    for state in [None, Some("updating"), Some("Waiting for future clock"), Some("System lock"), Some("User lock")] {
        assert_eq!(waiting_on_lock(state, false), None, "{state:?}");
    }
}

#[test]
fn a_known_table_level_lock_keeps_its_native_meaning_instead_of_becoming_metadata_lock() {
    crate::reads::testing::complete(async {
        let native = row_with(1, "Query", true, &[("state", Value::from("Waiting for table level lock"))]);
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![native])]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        let row = frame.observations.into_iter().next().unwrap();
        assert_eq!(row.waiting_on_lock, Some(true));
        assert_eq!(row.wait.as_ref().unwrap().native_type.as_deref(), Some("Waiting for table level lock"));
        assert_eq!(reader.queries.len(), 2);
    });
}

#[test]
fn witness_and_native_visibility_restrictions_preserve_rows_without_complete_absence() {
    crate::reads::testing::complete(async {
        let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row(1, "Query", true), row(2, "Query", true)])]);
        let frame = observe(&mut reader, &metadata(), &budget).await.unwrap();
        assert_eq!(frame.observations.len(), 1);
        assert_eq!(frame.native_rows, 2);
        assert_eq!(frame.coverage.stopped, Some(CollectionStop::RowLimit));
        assert_eq!(reader.queries[1].2, 2);
        let mut meta = metadata();
        meta.grants = login("USAGE");
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row(1, "Query", true)])]);
        let frame = observe(&mut reader, &meta, &CollectionBudget::default()).await.unwrap();
        assert_eq!(frame.observations.len(), 1);
        assert_eq!(frame.coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(
            frame.coverage.missing_right,
            Some(culprit_model::MissingRight::Named { rights: vec!["PROCESS".into()] })
        );
        assert!(!frame.coverage.complete_scope);
    });
}

#[test]
fn unavailable_or_cancelled_native_reads_do_not_run_optional_enrichment() {
    crate::reads::testing::complete(async {
        for stop in [
            CollectionStop::Cancelled,
            CollectionStop::TimedOut,
            CollectionStop::ByteLimit,
            CollectionStop::CancellationUnconfirmed,
        ] {
            let mut reader = Read::with(vec![Err(stop.error())]);
            let error = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), stop);
            assert_eq!(reader.queries.len(), 1);
        }
    });
}

#[test]
fn native_thread_default_schema_is_retained_independently_of_a_current_statement_schema_and_state_age() {
    for (command, current) in [("Query", true), ("Sleep", false)] {
        let row = row_with(
            1,
            command,
            current,
            &[
                ("db", Value::from("session-default")),
                ("request_db", Value::from("statement-default")),
                ("seconds", Value::from(999u64)),
            ],
        );
        let point = decode_point(&row, "session-default");
        let native = &point.session_context;
        assert_eq!(native.default_database.as_deref(), Some("session-default"));
        assert_eq!(native.request_schema.as_deref(), current.then_some("statement-default"));
        assert_eq!(point.database.as_deref(), Some(if current { "statement-default" } else { "session-default" }));
        assert!(native.is_client_thread(point.command.as_deref()));
        assert!(point.session_counters.logical_reads.is_none());
    }
}

#[test]
fn internal_and_unknown_native_thread_classes_are_retained_without_becoming_clients_from_user_labels() {
    for (kind, name) in [
        ("BACKGROUND", "thread/sql/one_connection"),
        ("FOREGROUND", "thread/sql/slave_sql"),
        ("FOREGROUND", "thread/sql/thread_pool_worker"),
    ] {
        let row = row_with(
            1,
            "Query",
            true,
            &[
                ("thread_type", Value::from(kind)),
                ("thread_name", Value::from(name)),
                ("user_name", Value::from("ordinary-app-user")),
            ],
        );
        let point = decode_point(&row, "shop");
        let native = &point.session_context;
        assert!(!native.is_client_thread(point.command.as_deref()));
        assert_eq!(native.thread_type.as_deref(), Some(kind));
        assert_eq!(native.thread_name.as_deref(), Some(name));
    }
}

#[test]
fn null_default_schema_or_native_class_remains_unknown_and_does_not_borrow_the_request_schema() {
    let row = row_with(1, "Query", true, &[("db", Value::Null), ("thread_name", Value::Null)]);
    let point = decode_point(&row, "shop");
    assert_eq!(point.database.as_deref(), Some("shop"));
    let native = &point.session_context;
    assert!(native.default_database.is_none() && native.thread_name.is_none());
    assert_eq!(native.request_schema.as_deref(), Some("shop"));
    assert!(!native.is_client_thread(point.command.as_deref()));
}

#[test]
fn selected_default_schema_frame_refuses_a_foreign_or_null_native_default_without_extra_reads() {
    crate::reads::testing::complete(async {
        for db in [Value::from("foreign"), Value::Null] {
            let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row_with(1, "Query", true, &[("db", db)])])]);
            let error = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.err().unwrap();
            assert_eq!(
                error.detail,
                Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceChanged))
            );
            assert_eq!(reader.queries.len(), 2);
        }
    });
}

/// One poll of a server that answers with these rows.
fn poll(meta: &metadata::Metadata, max_rows: u32, rows: Vec<Rec>) -> (Frame, String) {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(rows)]);
        let budget = CollectionBudget { max_snapshot_rows: max_rows, ..Default::default() };
        let frame = observe(&mut reader, meta, &budget).await.unwrap();
        assert_eq!(reader.queries.len(), 2);
        (frame, reader.queries.pop().unwrap().0)
    })
}

/// The server never calls a client's session a daemon.
#[test]
fn one_session_that_cannot_be_true_costs_only_itself() {
    let of = |rows: Vec<Rec>| {
        let (frame, _) = poll(&metadata(), 5, rows);
        let sessions = frame.observations.iter().map(|session| session.key.session.generation.clone());
        assert_eq!((frame.coverage.state, frame.coverage.complete_scope), (SourceState::Partial, false));
        (sessions.collect::<Vec<_>>(), frame.coverage.unfit_rows)
    };
    let of_thread = |thread: u64| row_with(1, "Sleep", false, &[("thread_id", thread.into())]);
    let one = |why| vec![UnfitRows { why, rows: 1 }];
    let listed = |thread: u64| vec![thread.to_string()];
    assert_eq!(of(vec![row(2, "Daemon", false), of_thread(99)]), (listed(99), one(UnfitRow::Impossible)));
    assert_eq!(of(vec![of_thread(99), of_thread(99)]), (listed(99), one(UnfitRow::ListedTwice)));
    assert_eq!(of(vec![of_thread(100), of_thread(99)]), (listed(100), one(UnfitRow::EndedSession)));

    let refused = crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row(2, "Daemon", false)])]);
        observe(&mut reader, &metadata(), &CollectionBudget::default()).await.err().unwrap()
    });
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage, "nothing is left to report");
}

#[test]
fn an_update_that_waits_for_a_row_is_a_lock_wait_although_the_process_list_says_that_it_works() {
    let updating = || row_with(1, "Query", true, &[("state", "updating".into()), ("seconds", 40u64.into())]);
    let waiter = in_transaction(updating(), 421, 45_000, Some(40_000));
    let holder = in_transaction(row(2, "Sleep", false), 420, 90_000, None);
    let (frame, _) = poll(&metadata(), 500, vec![waiter, holder, updating().with_fields(&[("id", 3u64.into())])]);
    let [waiter, holder, working] = frame.observations.as_slice() else { panic!("three sessions") };

    assert_eq!(waiter.waiting_on_lock, Some(true));
    let wait = waiter.wait.as_ref().unwrap();
    assert_eq!((wait.native_type.as_deref(), wait.elapsed_ms), (Some("LOCK WAIT"), Some(Counter::new(40_000))));
    assert_eq!(waiter.state, "updating");
    assert!(waiter.key.transaction.is_none(), "the statement already names this work");
    assert_eq!((waiter.open_transactions, waiter.transaction_age_ms), (Some(1), Some(Counter::new(45_000))));

    assert_eq!(holder.key.transaction.as_deref(), Some("420"));
    assert_eq!((holder.open_transactions, holder.transaction_age_ms), (Some(1), Some(Counter::new(90_000))));
    assert!(holder.waiting_on_lock.is_none() && holder.wait.is_none());

    // No transaction in the list isn't the proof that there is none.
    assert!(working.waiting_on_lock.is_none() && working.wait.is_none() && working.open_transactions.is_none());
    assert!(frame.coverage.complete_scope);
}

/// Another tool can keep InnoDB's list of the transactions old. The list of the locks is never old, but asking for all of
/// it costs a server with a long queue too much for a poll.
#[test]
fn a_request_that_waits_is_found_also_while_the_list_of_the_transactions_is_old() {
    let after = |id, seconds: u64, now: u64| {
        let elapsed = seconds * 1_000_000_000_000;
        row_with(id, "Query", true, &[("state", "updating".into()), ("elapsed_ps", elapsed.into())])
            .with_fields(&[("row_waits_now", now.into()), ("row_waits_listed", 1u64.into())])
    };
    let rows = |now| {
        let listed = in_transaction(after(1, 40, now), 421, 45_000, Some(40_000));
        let idle = row(2, "Sleep", false).with_fields(&[("elapsed_ps", 9_000_000_000_000u64.into())]);
        // Its last statement has ended, and the next one hasn't begun.
        let between = row_with(6, "Query", false, &[("elapsed_ps", 50_000_000_000_000u64.into())])
            .with_fields(&[("row_waits_now", now.into()), ("row_waits_listed", 1u64.into())]);
        vec![listed, idle, after(3, 5, now), after(4, 30, now), after(5, 0, now), between]
    };
    let answer = |thread: u64, waits| Rec::from_values(vec![("thread_id", thread.into()), ("waits", waits)]);
    crate::reads::testing::complete(async {
        let answers = vec![answer(103, Value::Null), answer(104, 1u64.into())];
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(rows(2)), Ok(answers)]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        let waits: Vec<_> = frame
            .observations
            .iter()
            .filter_map(|row| Some((row.key.session.id.as_str(), row.waiting_on_lock?, row.wait.as_ref()?.elapsed_ms)))
            .collect();
        assert_eq!(waits, [("1", true, Some(Counter::new(40_000))), ("4", true, None)]);
        assert_eq!(frame.counted.waiting_for_lock, Some(2), "the server's own count has the same gap as its list");
        let (sql, threads, _) = &reader.queries[2];
        assert_eq!(*sql, gaps::waiting_threads_query(2));
        assert_eq!(*threads, [Value::UInt(104), Value::UInt(103)], "whoever runs longest comes first");

        // The list has everybody who waits, so nobody is asked again.
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(rows(1))]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        assert_eq!((reader.queries.len(), frame.counted.waiting_for_lock), (2, Some(1)));
    });
}

/// While MariaDB makes the list for a long queue, nobody else can change a row.
#[test]
fn a_poll_does_without_the_list_while_the_queue_is_long_and_ends_no_wait_by_that() {
    let mut server = metadata();
    (server.connection.flavor, server.connection.version) = (Flavor::Mariadb, "11.8.9-MariaDB".into());
    let answer = |now: u64, listed: Value| {
        let row = row_with(1, "Query", true, &[("state", "updating".into())]);
        let row = if listed == Value::Null { row } else { in_transaction(row, 421, 45_000, Some(40_000)) };
        row.with_fields(&[("row_waits_now", now.into()), ("row_waits_listed", listed)])
    };
    let mut earlier = EarlierPolls::default();
    // What the server answers, why the poll doesn't know everybody who waits, and who waits as far as it knows.
    for (row, stopped, waiting) in [
        (answer(3, 3u64.into()), None, 1),
        (answer(1_500, Value::Null), Some((CollectionStop::Pressure, WhyPartial::TooCostly)), 0),
        (answer(1_500, 1_017u64.into()), Some((CollectionStop::SourceUnavailable, WhyPartial::LeftOut)), 1),
        (answer(3, 3u64.into()), None, 1),
    ] {
        crate::reads::testing::complete(async {
            let mut reader = Read::with(vec![Ok(consumers(true)), Ok(vec![row])]);
            let budget = CollectionBudget::default();
            let frame = super::observe(&mut reader, &server, &budget, &mut earlier).await.unwrap();
            assert_eq!(reader.queries.len(), 2, "the statement asks for the length of the queue itself");
            assert_eq!(frame.coverage.stopped.zip(frame.coverage.why_partial), stopped);
            assert_eq!(frame.coverage.complete_scope, stopped.is_none());
            assert_eq!(frame.counted.waiting_for_lock, stopped.is_none().then_some(1), "or it counts too few");
            assert_eq!(frame.observations.iter().filter(|row| row.wait.is_some()).count(), waiting);
        });
    }
}

/// The server counts the waits of all its databases together.
#[test]
fn a_long_request_that_works_isnt_blamed_for_a_wait_in_another_database() {
    let running = |id: u64| {
        row_with(id, "Query", true, &[("state", "updating".into()), ("elapsed_ps", 90_000_000_000_000u64.into())])
            .with_fields(&[("row_waits_now", 1u64.into()), ("row_waits_listed", 0u64.into())])
    };
    let works = |id: u64| Rec::from_values(vec![("thread_id", (100 + id).into()), ("waits", Value::Null)]);
    crate::reads::testing::complete(async {
        let mut earlier = EarlierPolls::default();
        for poll in 1..=5 {
            let rows = vec![Ok(consumers(true)), Ok(vec![running(1)]), Ok(vec![works(1)])];
            let mut reader = Read::with(rows);
            let budget = CollectionBudget::default();
            let frame = super::observe(&mut reader, &metadata(), &budget, &mut earlier).await.unwrap();
            let [busy] = frame.observations.as_slice() else { panic!("one session") };
            assert!(busy.waiting_on_lock.is_none() && busy.wait.is_none(), "poll {poll}");
            assert_eq!(frame.counted.waiting_for_lock, Some(0), "poll {poll}: nobody of this database waits");
            assert_eq!(reader.queries.len(), if poll <= 3 { 3 } else { 2 }, "poll {poll}");
        }

        // With more requests than one poll asks, somebody of this database can wait unseen.
        let many = 1..=ASKED_AGAIN as u64 + 1;
        let answers = many.clone().take(ASKED_AGAIN).map(works).collect();
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(many.map(running).collect()), Ok(answers)]);
        let frame = observe(&mut reader, &metadata(), &CollectionBudget::default()).await.unwrap();
        assert_eq!((reader.queries[2].1.len(), frame.counted.is_empty()), (ASKED_AGAIN, true));
        assert!(!frame.coverage.fully_observed(), "so nobody can take a wait for ended");
    });
}

#[test]
fn every_server_is_asked_how_many_wait_now_beside_its_list() {
    for (version, status) in [
        ("8.4.6", "performance_schema.global_status"),
        ("5.7.44", "performance_schema.global_status"),
        ("11.8.9-MariaDB", "information_schema.GLOBAL_STATUS"),
    ] {
        let sql = |open| crate::activity::instrumented_query(Flavor::of_version(version), version, 501, open);
        let counter =
            format!("FROM {status} WHERE VARIABLE_NAME IN ('Innodb_row_lock_current_waits','Threads_running')");
        assert!(sql(true).contains(&counter), "{version}");
        assert!(sql(false).contains(&counter), "{version}: any login may ask for the counter");
        assert!(!sql(false).contains("row_waits_listed"), "{version}: this poll doesn't read the list");
    }
}

#[test]
fn a_statement_that_sleeps_pauses_and_waits_for_no_lock() {
    let with = |state: &str| row_with(1, "Query", true, &[("state", state.into())]);
    for (state, pauses) in [("User sleep", true), ("executing", false), ("Waiting for table metadata lock", false)] {
        let (frame, _) = poll(&metadata(), 500, vec![with(state)]);
        let [row] = frame.observations.as_slice() else { panic!("one session") };
        assert_eq!(row.is_pausing(), pauses, "{state}");
        assert_eq!(row.waiting_on_lock.is_some(), state.starts_with("Waiting"), "{state}");
    }
}

#[test]
fn a_wait_or_a_transaction_of_unknown_age_is_still_there() {
    let waiter = in_transaction(row(1, "Query", true), 421, 0, Some(0))
        .with_fields(&[("transaction_ms", Value::Null), ("row_wait_ms", Value::Null)]);
    let (frame, _) = poll(&metadata(), 500, vec![waiter]);
    let waiter = &frame.observations[0];
    assert_eq!((waiter.waiting_on_lock, waiter.open_transactions), (Some(true), Some(1)));
    assert!(waiter.wait.as_ref().unwrap().elapsed_ms.is_none() && waiter.transaction_age_ms.is_none());
}

#[test]
fn a_login_without_process_gets_its_poll_without_a_verdict_on_row_locks() {
    let mut meta = metadata();
    meta.grants = login("USAGE");
    let updating = row_with(1, "Query", true, &[("state", "updating".into())]);
    let (frame, sql) = poll(&meta, 500, vec![updating]);
    assert!(!sql.contains("INNODB_TRX"), "the server refuses the whole statement");
    assert!(sql.contains("ORDER BY") && !sql.contains("trx."), "{sql}");
    let row = &frame.observations[0];
    assert!(row.waiting_on_lock.is_none() && row.open_transactions.is_none());
    assert_eq!(frame.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert!(!frame.coverage.complete_scope);
}

/// If the server didn't say which rights the login has, its answer about the transactions does.
#[test]
fn a_poll_that_doesnt_know_its_rights_learns_from_the_server_whether_it_sees_every_session() {
    let mut meta = metadata();
    meta.grants = Grants::default();
    let poll = |answers: Vec<Result<Vec<Rec>>>| {
        let mut replies = vec![Ok(consumers(true))];
        replies.extend(answers);
        let mut reader = Read::with(replies);
        let frame = crate::reads::testing::complete(observe(&mut reader, &meta, &CollectionBudget::default()));
        (frame, reader.queries.len())
    };
    let (frame, asked) = poll(vec![Ok(vec![row(1, "Query", true)])]);
    let coverage = frame.unwrap().coverage;
    assert_eq!((coverage.complete_scope, coverage.error_code, asked), (true, None, 2));

    let refused = || Err(Error::new(ErrorCode::PermissionDenied, "you need the PROCESS privilege"));
    let (frame, asked) = poll(vec![refused(), Ok(vec![row(1, "Query", true)])]);
    let coverage = frame.unwrap().coverage;
    assert_eq!((coverage.complete_scope, coverage.error_code), (false, Some(ErrorCode::PermissionDenied)));
    assert_eq!(asked, 3, "the sessions once more, without the list that the server refused");

    let slow = || Err(Error::new(ErrorCode::Timeout, "too slow"));
    assert_eq!(poll(vec![slow()]).0.err().unwrap().code, ErrorCode::Timeout, "that says nothing about a right");
}

#[test]
fn a_poll_at_its_limit_says_how_many_sessions_the_server_had() {
    let with_count = |id| {
        row(id, "Query", true).with_fields(&[
            ("sessions", 1_234u64.into()),
            ("lock_waiting_sessions", 7u64.into()),
            ("waiting_sessions", 8u64.into()),
            ("running_sessions", 40u64.into()),
            ("left_open_sessions", 3u64.into()),
        ])
    };
    let (frame, sql) = poll(&metadata(), 1, vec![with_count(1), with_count(2)]);
    let counted = CountedSessions {
        waiting_for_lock: Some(7),
        waiting: Some(8),
        running: Some(40),
        idle_in_transaction: Some(3),
    };
    assert_eq!((frame.observations.len(), frame.native_rows, frame.counted), (1, 1_234, counted));
    assert_eq!(frame.coverage.stopped, Some(CollectionStop::RowLimit));
    assert!(sql.contains("COUNT(*) OVER every_session AS sessions, COUNT(CASE WHEN trx.trx_state='LOCK WAIT' OR "));
    for count in [
        " OR t.PROCESSLIST_STATE='User sleep' THEN 1 END) OVER every_session AS waiting_sessions",
        "COUNT(CASE WHEN t.PROCESSLIST_COMMAND<>'Sleep' THEN 1 END) OVER every_session AS running_sessions",
        "'Sleep' AND trx.trx_id IS NOT NULL THEN 1 END) OVER every_session AS left_open_sessions",
    ] {
        assert!(sql.contains(count), "{count} in {sql}");
    }
    let windows = sql.matches("OVER every_session").count();
    assert_eq!(
        (windows, sql.matches("OVER").count()),
        (5, 6),
        "MySQL reads the list again for each other window, and only the order needs one: {sql}"
    );
    let window = sql.find("WINDOW every_session AS (), each_kind AS (PARTITION BY ").unwrap();
    assert!(sql.find("WHERE t.TYPE").unwrap() < window && window < sql.rfind(") listed ORDER BY").unwrap(), "{sql}");

    let mut old = metadata();
    old.connection.version = "5.7.44".into();
    let (frame, sql) = poll(&old, 1, vec![row(1, "Query", true), row(2, "Query", true)]);
    assert_eq!((frame.observations.len(), frame.native_rows), (1, 2), "at least the ones that it sent");
    assert!(frame.counted.is_empty(), "nobody counted them");
    assert!(!sql.contains("OVER") && !sql.contains("WINDOW"), "{sql}");
}

#[test]
fn a_poll_with_every_session_counts_each_kind_itself_where_the_server_cant() {
    let waiter = |id| in_transaction(row(id, "Query", true), 420 + id, 45_000, Some(40_000));
    let queued = |id| row_with(id, "Query", true, &[("state", "Waiting for table metadata lock".into())]);
    let mut old = metadata();
    old.connection.version = "5.7.44".into();
    let counted = |meta: &metadata::Metadata, max_rows, rows| poll(meta, max_rows, rows).0.counted;
    let of = |waiting, running, left_open| CountedSessions {
        waiting_for_lock: Some(waiting),
        waiting: Some(waiting),
        running: Some(running),
        idle_in_transaction: Some(left_open),
    };
    let unknown = CountedSessions::default();
    let left_open = || in_transaction(row(4, "Sleep", false), 424, 45_000, None);
    let sessions = || vec![waiter(1), queued(2), row(3, "Query", true), left_open()];
    assert_eq!(counted(&old, 4, sessions()), of(2, 3, 1), "one waits for a row and one for a table");
    assert_eq!(counted(&old, 3, sessions()), unknown, "more could wait among those that it left out");
    assert_eq!(counted(&old, 4, vec![row(1, "Query", true)]), of(0, 1, 0));
    assert_eq!(counted(&old, 4, vec![]), of(0, 0, 0), "no session, so none of any kind");

    let unnamed = waiter(2).with_fields(&[("thread_id", Value::Null)]);
    assert_eq!(counted(&old, 4, vec![waiter(1), unnamed]), unknown, "one of them can't be shown");
    old.grants = login("USAGE");
    assert_eq!(counted(&old, 4, vec![queued(1)]), unknown, "this login isn't told who waits for a row");
}

#[test]
fn the_poll_reads_each_list_of_the_server_once_and_not_again_for_every_session() {
    let sql = crate::activity::instrumented_query(Flavor::Mariadb, "11.8.0", 501, true);
    let requests = "performance_schema.events_statements_current";
    assert!(sql.contains(&format!("FROM {requests} WHERE NESTING_EVENT_LEVEL=0 LIMIT 100000) ")), "{sql}");
    assert_eq!(sql.matches(requests).count(), 1, "{sql}");
    assert!(sql.contains("GROUP BY trx_mysql_thread_id LIMIT 100000) trx "), "{sql}");
    assert_eq!(
        sql.matches("INNODB_TRX").count(),
        2,
        "once for the sessions, and once for how many of them wait: {sql}"
    );
}

/// There the server lists the statement of the client and every statement inside that still runs. A chain has one row for
/// each session, so the others pushed out who held the lock.
#[test]
fn a_session_inside_a_procedure_is_listed_once() {
    let poll = crate::activity::instrumented_query(Flavor::Mysql, "8.4.0", 501, true);
    let request = selected_request_query(Flavor::Mysql, "NULL AS info", 2);
    let chain = selected_participants_query(2, 3, InnodbLists::Cheap).unwrap();
    let live = crate::activity::live_query(Flavor::Mysql, "8.4.0", true);
    for sql in [poll, request, chain, live] {
        assert!(sql.contains("NESTING_EVENT_LEVEL=0"), "{sql}");
    }
}

#[test]
fn a_limit_cuts_off_the_sessions_that_explain_a_block_last() {
    let sql = |version, open| crate::activity::instrumented_query(Flavor::of_version(version), version, 501, open);
    let kinds = |open| {
        let states = culprit_mysql_portable::LOCK_WAIT_STATES.iter().map(|state| format!("'{state}'"));
        let states = states.collect::<Vec<_>>().join(",");
        let (row, holds) = match open {
            true => (
                "trx.trx_state='LOCK WAIT' OR ",
                "WHEN trx.trx_id IS NOT NULL THEN IF(t.PROCESSLIST_COMMAND<>'Sleep',1,2) ",
            ),
            false => ("", ""),
        };
        format!(
            "CASE WHEN {row}t.PROCESSLIST_STATE IN ({states}) THEN 0 {holds}\
             WHEN t.PROCESSLIST_COMMAND<>'Sleep' THEN 3 ELSE 4 END"
        )
    };
    let oldest =
        |open| format!("{}t.PROCESSLIST_TIME DESC,t.PROCESSLIST_ID", if open { "trx.trx_started," } else { "" });
    for version in ["8.4.6", "8.0.46", "10.6.27-MariaDB", "11.8.9-MariaDB"] {
        for open in [true, false] {
            let (sql, kinds, oldest) = (sql(version, open), kinds(open), oldest(open));
            assert!(sql.ends_with(") listed ORDER BY kind=4 OR place>50,kind,place LIMIT 501"), "{version}: {sql}");
            assert!(
                sql.contains(&format!(", {kinds} AS kind, ROW_NUMBER() OVER each_kind AS place,")),
                "{version}: {sql}"
            );
            assert!(
                sql.contains(&format!("each_kind AS (PARTITION BY {kinds} ORDER BY {oldest})")),
                "{version}: {sql}"
            );
        }
    }
    // It can't number the sessions of a kind.
    for open in [true, false] {
        let end = format!(" ORDER BY {},{} LIMIT 501", kinds(open), oldest(open));
        assert!(sql("5.7.44", open).ends_with(&end), "{}", sql("5.7.44", open));
    }
}

#[test]
fn a_session_whose_statement_is_over_neither_runs_nor_is_idle() {
    let phase = |command, current| {
        let point = decode_point(&row(1, command, current), "shop");
        crate::session_context::MysqlSessionContext::phase(&point).0
    };
    use culprit_model::identity::SessionLifecycle::{Idle, Running, Unknown};
    assert_eq!([phase("Sleep", false), phase("Query", true), phase("Query", false)], [Idle, Running, Unknown]);
}

/// The server counts the seconds of an idle session from the start of its last statement, not from its end.
#[test]
fn an_idle_session_says_when_it_began_its_last_statement_and_how_long_that_took() {
    let last = |command, current, changes: &[(&str, Value)]| {
        let changed = [("seconds", Value::from(9u64)), ("elapsed_ps", Value::from(3_002_000_000_000u64))];
        let row = row_with(1, command, current, &changed).with_fields(changes);
        let point = decode(&row, "shop", true).unwrap().unwrap();
        (point.last_request_age_ms.map(Counter::get), point.session_context.last_statement_ms.map(Counter::get))
    };
    assert_eq!(last("Sleep", false, &[]), (Some(9_000), Some(3_002)));
    let took = |ms: u64| [("elapsed_ps", Value::from(ms * 1_000_000_000))];
    assert_eq!(last("Sleep", false, &took(10_000)), (Some(9_000), Some(10_000)), "the seconds are rounded");
    let unknown = (None, None);
    assert_eq!(last("Sleep", false, &took(10_001)), unknown, "the session has sent something else since");
    for lacks in ["event_id", "end_event_id", "elapsed_ps", "seconds"] {
        assert_eq!(last("Sleep", false, &[(lacks, Value::Null)]), unknown, "{lacks}");
    }
    assert_eq!(last("Sleep", false, &[("instrumented", "NO".into())]), unknown);
    assert_eq!(last("Query", true, &[]), unknown, "it still runs");
    assert_eq!(last("Query", false, &[]), unknown, "nobody knows what it does now");
    let row = row_with(1, "Sleep", false, &[]);
    assert!(decode(&row, "shop", false).unwrap().unwrap().last_request_age_ms.is_none(), "the server records nothing");
}

#[test]
fn a_statement_that_an_ended_session_left_behind_isnt_told_as_one_of_the_new_session() {
    for (thread, is_its_own) in [(107u64, true), (55, false)] {
        let changes = [("statement_thread_id", thread.into()), ("elapsed_ps", 0u64.into())];
        let point = decode_point(&row_with(7, "Sleep", false, &changes), "shop");
        assert_eq!((point.query_hash.is_some(), point.last_request_age_ms.is_some()), (is_its_own, is_its_own));
    }
}

#[test]
fn a_running_statement_is_maintenance_by_its_kind_without_its_text() {
    use culprit_model::MaintenanceKind::*;
    for (event, kind) in [
        ("statement/sql/select", None),
        ("statement/sql/alter_table", None),
        ("statement/sql/create_index", Some(IndexCreate)),
        ("statement/sql/optimize", Some(TableOptimize)),
        ("statement/sql/analyze", Some(Statistics)),
        ("statement/sql/repair", Some(TableRepair)),
        ("statement/sql/check", Some(IntegrityCheck)),
    ] {
        let point = decode_point(&row_with(1, "Query", true, &[("statement_event", Value::from(event))]), "shop");
        assert_eq!(point.statement_maintenance.and_then(|statement| statement.maintenance_kind()), kind, "{event}");
        assert!(!point.statement.is_available());
    }
    let ended = decode_point(
        &row_with(1, "Sleep", false, &[("statement_event", Value::from("statement/sql/optimize"))]),
        "shop",
    );
    assert!(!ended.is_maintenance(), "the statement of an idle session has ended");
}

/// Every joined list: its name, its columns and those that the statement takes from it. A list can have lists inside it,
/// and a name belongs to the nearest SELECT that joins a list by it.
fn joined_lists(sql: &str) -> Vec<(&str, &str, Vec<&str>)> {
    const LIST: &str = "(SELECT ";
    let end_of = |start: usize| {
        let mut open = 1;
        let end = sql[start..].find(|letter: char| {
            open += i32::from(letter == '(') - i32::from(letter == ')');
            open == 0
        });
        start + end.unwrap()
    };
    let lists = sql.match_indices(LIST).map(|(at, _)| at + LIST.len()).map(|start| (start, end_of(start)));
    let lists: Vec<_> = [(0, sql.len())].into_iter().chain(lists).collect();
    // The SELECTs around a place, the nearest one first: where each list begins, and the part of its UNION.
    let selects_around = |at: usize| {
        let around = |at| lists.iter().rev().filter(move |(start, end)| (*start..*end).contains(&at));
        let unions: Vec<_> = sql[..at].match_indices("UNION ").map(|(union, _)| union).collect();
        let part = move |list| unions.iter().rfind(|union| around(**union).next() == Some(list)).copied();
        around(at).map(move |list| (list.0, part(list)))
    };
    let joined = sql.match_indices("JOIN (SELECT ").map(|(at, join)| {
        let start = at + join.len();
        let end = end_of(start);
        let alias = sql[end + 1..].split_whitespace().next().unwrap();
        (selects_around(at).next().unwrap(), alias, sql[start..end].split("FROM").next().unwrap())
    });
    let joined: Vec<_> = joined.collect();
    let is_word = |letter: char| letter.is_alphanumeric() || "_.".contains(letter);
    let taken = |select, alias: &str| {
        let joins = |select: &_| joined.iter().any(|(by, name, _)| (by, *name) == (select, alias));
        let places = sql.match_indices(alias).filter(|(at, _)| !sql[..*at].ends_with(is_word));
        let own = places.filter(|(at, _)| selects_around(*at).find(joins) == Some(select));
        let after = own.filter_map(|(at, _)| sql[at + alias.len()..].strip_prefix('.'));
        let columns = after.filter_map(|rest| rest.split(|letter| !is_word(letter)).next());
        columns.filter(|column| !column.is_empty()).collect()
    };
    joined.iter().map(|&(select, alias, columns)| (alias, columns, taken(select, alias))).collect()
}

/// Everything that Culprit sends to each release: the declared reads, Live and the scan.
fn every_statement() -> impl Iterator<Item = (Flavor, &'static str, String)> {
    use crate::reads::{DECLARED, capture::recipes::Server};
    let servers = ["8.4.6", "8.0.46", "5.7.44", "11.8.9-MariaDB", "10.11.15-MariaDB", "10.6.24-MariaDB"];
    servers.into_iter().flat_map(|version| {
        let flavor = Flavor::of_version(version);
        let lists = InnodbLists::of(flavor, version);
        let server = Server { flavor, version };
        let declared = DECLARED.iter().flat_map(move |read| (read.statements)(server).unwrap());
        let interactive = [
            crate::activity::live_query(flavor, version, true),
            crate::scan::pressure::oldest_sql(lists, true),
            crate::scan::pressure::sessions_sample_sql(lists),
            crate::lock_capture::RowLockList::of(flavor, version).sql(flavor),
        ];
        declared.chain(interactive).map(move |sql| (flavor, version, sql))
    })
}

/// The session of a read has chosen no database, so `DATABASE()` is NULL there and nothing is equal to it. The server gives no
/// error then: the poll had no session at all, and the scripted servers of the other tests don't notice. Only the editor asks
/// in a session that has chosen one.
#[test]
fn no_statement_of_a_read_asks_for_the_database_of_its_session() {
    for (_, version, sql) in every_statement() {
        let upper = sql.to_ascii_uppercase();
        // The second name is a synonym.
        for name in ["DATABASE()", "SCHEMA()"] {
            assert!(!upper.contains(name), "{version}: {name} is empty in {sql}");
        }
    }
}

/// MySQL 8 makes its lists in 6 to 12 ms for 1,000 who wait. The others need seconds, and everybody else has to wait.
#[test]
fn every_statement_does_without_innodbs_lists_while_many_wait_if_the_server_would_stop_for_them() {
    use crate::innodb_transactions::lists::tests::lists_read;
    let mut lists = 0;
    for (flavor, version, sql) in every_statement() {
        let is_dear = InnodbLists::of(flavor, version) != InnodbLists::Cheap;
        for (list, does_without) in lists_read(&sql, flavor, version) {
            assert_eq!(does_without, is_dear, "{version}: {list} in {sql}");
            lists += 1;
        }
    }
    assert!(lists > 60, "only {lists} were found");
}

/// A joined list gives only the columns that it names. A server refuses the whole read if a statement asks for another.
#[test]
fn a_joined_list_names_every_column_that_the_statement_takes_from_it() {
    for (_, _, sql) in every_statement() {
        for (alias, columns, taken) in joined_lists(&sql) {
            let named: Vec<_> = columns.split(',').filter_map(|column| column.split_whitespace().last()).collect();
            assert!(!taken.is_empty(), "nothing takes a column from {alias}");
            for column in taken {
                assert!(named.contains(&column), "{alias} has no {column}: {columns}");
            }
        }
    }
}

#[test]
fn the_name_of_a_database_is_written_as_one_text_into_its_only_place() {
    let sql = "SELECT 1 FROM t WHERE db=CAST(? AS BINARY) AND id=1";
    for (name, written) in [("shop", "'shop'"), (r"o'brien\", r"'o''brien\\'"), ("why?", "'why?'")] {
        let expected = format!("SELECT 1 FROM t WHERE db=CAST({written} AS BINARY) AND id=1");
        assert_eq!(crate::activity::of_database(sql, name).unwrap(), expected);
    }
    let twice = format!("{sql} AND db=?");
    let compares_otherwise = ["db=?", "db=CAST(? AS CHAR)", "db<>CAST(? AS BINARY)"];
    let compares_otherwise = compares_otherwise.map(|names| format!("SELECT 1 FROM t WHERE {names} AND id=1"));
    let refused = ["SELECT 1", &twice].into_iter().chain(compares_otherwise.iter().map(String::as_str));
    for (sql, name) in refused.map(|sql| (sql, "shop")).chain([(sql, "sh\0p")]) {
        assert!(crate::activity::of_database(sql, name).is_err(), "{sql} {name:?}");
    }
}

/// The catalog has `Shop` with the setting 2. MySQL lists its sessions under `shop`, and MariaDB as each client wrote it.
#[test]
fn a_poll_finds_the_sessions_of_a_database_that_the_server_lists_under_another_spelling() {
    use crate::names::Spelling;
    let as_listed = |id: u64, db: &str| row_with(id, "Query", true, &[("db", db.into()), ("request_db", db.into())]);
    for (flavor, version, listed) in
        [(Flavor::Mysql, "8.4.0", ["shop", "shop"]), (Flavor::Mariadb, "11.8.0", ["Shop", "SHOP"])]
    {
        let mut meta = metadata();
        (meta.connection.flavor, meta.connection.version) = (flavor, version.into());
        (meta.connection.database_name, meta.connection.spelling) = ("Shop".into(), Spelling::Folded("shop".into()));
        let sessions = vec![as_listed(7, listed[0]), as_listed(8, listed[1])];
        let mut reader = Read::with(vec![Ok(consumers(true)), Ok(sessions)]);
        let budget = CollectionBudget::default();
        let polled = observe(&mut reader, &meta, &budget);
        let frame = crate::reads::testing::complete(polled).unwrap();
        let shown = frame.observations.iter().map(|row| (row.key.session.id.as_str(), row.database.as_deref()));
        assert_eq!(shown.collect::<Vec<_>>(), [("7", Some("Shop")), ("8", Some("Shop"))], "{version}");
        assert!(reader.queries[1].0.contains("=CAST('shop' AS BINARY)"), "{}", reader.queries[1].0);
    }
}

/// An empty list would look as if nobody were connected.
#[test]
fn a_poll_that_cannot_tell_who_is_in_the_database_says_so_and_shows_no_empty_list() {
    let mut meta = metadata();
    (meta.connection.database_name, meta.connection.spelling) = ("ẞtore".into(), crate::names::Spelling::RareLetter);
    let mut reader = Read::with(vec![Ok(consumers(true))]);
    let budget = CollectionBudget::default();
    let polled = observe(&mut reader, &meta, &budget);
    let unknown = crate::reads::testing::complete(polled).err().expect("nobody can say who is connected to it");
    assert_eq!(unknown.code, ErrorCode::Unsupported);
    assert!(unknown.message.starts_with("The name ẞtore has a letter"), "{}", unknown.message);
}
