use crate::activity::MssqlActivityPoint;
use crate::activity::reads::held::fixture::{baseline_reader, census_row, reader, replace};
use crate::activity::reads::held::rows;
use crate::activity::reads::{IdentityDetail, sql};
use crate::activity::session_context::{
    MssqlIdleSessionConnection, MssqlRequestExecution, MssqlSessionContext, MssqlSessionTransaction,
};
use crate::row::{NativeRow, Val};
use crate::sql_parameter::SqlParameter;
use crate::test_support::{activity::ActivitySource, request_memory::context};
use culprit_model::{Counter, MeasurementScope};
use culprit_protocol::activity::{
    ActivityIndex as NativeActivityIndex, ActivitySession as _, CountedSessions, NativeSessionDetails as _,
};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner, CollectionStop, SourceShutdown};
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
    assert_eq!(reader.query_count(), 3);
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

fn native(row: &NativeRow) -> MssqlSessionContext {
    let record = rows::record(row).unwrap().unwrap();
    *record.facts.session_context.unwrap().native.unwrap()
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
            reserved_memory_bytes: Some(Counter::new(4 * 8_192)),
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
    assert_eq!(log(true, 77, Val::Null), None);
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
    assert!(query.contains("r.granted_query_memory AS request_reserved_pages"));
    assert!(query.contains("tx.log_bytes AS transaction_log_bytes"));
    for major in [12, 16] {
        let (query, sampled) = poll_of(major).await;
        assert!(sampled);
        assert!(query.contains("CONVERT(varchar(128),r.statement_sql_handle,2) AS request_statement_handle"));
        assert!(query.contains("r.statement_context_id AS request_statement_context"));
    }
}

/// One bad number doesn't cost the poll its other sessions, or this session its other facts.
#[test]
fn a_reserved_memory_that_can_not_be_right_is_only_missing() {
    let reserved = |value| replace(&census_row(42, Some(0), "Running"), &[("request_reserved_pages", value)]);
    let mut unread = Vec::new();
    let rows = [reserved(Val::Int(-1)), reserved(Val::Int(0)), reserved(Val::Null), census_row(43, None, "Sleeping")];
    let read = crate::row::decode_rows(&rows, &mut unread, rows::record).unwrap();
    let known: Vec<_> = read.iter().map(|one| one.as_ref().unwrap().facts.session_context.reserved_memory()).collect();
    assert_eq!(known, [None, Some(Counter::new(0)), None, None]);
    let [unread] = unread.as_slice() else { panic!("{unread:?}") };
    assert_eq!((unread.column.as_str(), unread.rows), ("request_reserved_pages", 1));
}

#[test]
fn a_request_with_an_impossible_identity_is_refused() {
    for (column, value) in [
        ("request_transaction_id", Val::Int(-1)),
        ("request_statement_handle", Val::Text("0900ab".into())),
        ("request_statement_handle", Val::Text("AB".repeat(65))),
        ("request_plan_hash", Val::Text("0123456789ABCDEF01".into())),
        ("transaction_opened_by_user", Val::Text("yes".into())),
    ] {
        let row = replace(&census_row(42, Some(0), "Running"), &[(column, value)]);
        assert!(rows::record(&row).is_err(), "{column}");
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
        assert_eq!(reader.query_count(), 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn limits_keep_request_priority_and_explicit_original_population_gaps() {
    let mut reader = baseline_reader(vec![census_row(42, Some(0), "Running"), census_row(55, None, "Sleeping")]);
    reader.fixture_options_mut().budget.max_snapshot_rows = 1;
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.snapshot.native_rows, 2);
    assert_eq!(frame.snapshot.observations, 1);
    assert!(!frame.snapshot.coverage.complete_scope);
    assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(frame.rows[0].key.session.id, "42");
    let query = &reader.session().calls[1].sql;
    assert!(query.contains("OR s.database_id=DB_ID()"));
    assert!(!query.contains("sys.dm_exec_sql_text"));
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

/// The server has far more sessions than a poll takes. SQL Server sorts them, so what matters comes in the first rows.
#[tokio::test]
async fn a_poll_that_is_cut_off_keeps_blockers_and_their_waiters_and_counts_the_rest() {
    let of = |all: i64, take: u32| {
        let counted = |row| {
            let columns: Vec<_> = NativeRow::columns(&row).map(|(name, value)| (name, value.clone())).collect();
            let counts =
                [("rows_in_scope", all), ("rows_waiting", 1), ("rows_running", 2), ("rows_idle_in_transaction", 0)];
            NativeRow::new(columns.into_iter().chain(counts.map(|(name, rows)| (name, Val::Int(rows)))))
        };
        let blocker = census_row(55, None, "Sleeping");
        let waiter = replace(&census_row(42, Some(0), "suspended"), &[("blocking_session_id", Val::Int(55))]);
        let rows = [blocker, waiter, census_row(43, Some(0), "Running")].map(counted);
        let mut reader = baseline_reader(rows.to_vec());
        reader.fixture_options_mut().budget.max_snapshot_rows = take;
        reader
    };
    let mut reader = of(681, 2);
    let frame = crate::activity::reads::held::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.snapshot.cut_off(), Some((2, 681)));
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
    let query = &reader.session().calls[1].sql;
    let rank = |condition: &str| query.find(condition).unwrap_or_else(|| panic!("{condition}"));
    let ranks = [
        "CASE WHEN a.reported_blocker=1 THEN 0",
        "WHEN NULLIF(a.blocking_session_id,a.session_id)<>0 THEN 1",
        "WHEN a.request_id IS NOT NULL AND a.wait_type IS NOT NULL THEN 2",
        "WHEN a.request_id IS NOT NULL THEN 3",
        "WHEN a.open_transaction_count>0 THEN 4",
    ];
    assert!(ranks.map(rank).is_sorted());
    for counted in [
        "SUM(CASE WHEN a.request_id IS NOT NULL AND (a.wait_type IS NOT NULL OR a.blocking_session_id<>0) THEN 1 ELSE 0 END) OVER() AS rows_waiting",
        "SUM(CASE WHEN a.request_id IS NOT NULL THEN 1 ELSE 0 END) OVER() AS rows_running",
    ] {
        assert!(query.contains(counted), "{counted}");
    }
    // A parallel request that waits for its own workers would otherwise count as a blocker.
    assert!(query.contains("(NULLIF(observed.blocking_session_id,observed.session_id),0,1,"));

    let whole = crate::activity::reads::held::census::capture(&mut of(3, 3), None).await.unwrap();
    assert_eq!((whole.snapshot.cut_off(), whole.snapshot.native_rows), (None, 3));
    let changed = crate::activity::reads::held::census::capture(&mut of(1, 2), None).await.unwrap();
    assert_eq!(changed.snapshot.cut_off(), Some((2, 3)), "a count below the rows that came isn't used");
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
        let record = rows::record(&row).unwrap().unwrap();
        assert!(record.current_locator().is_none());
        assert!(record.facts.statement_identity.is_none());
        let native = record.facts.session_context.as_ref().unwrap().native.as_deref().unwrap();
        assert_eq!(native.session_database_id.as_deref(), Some("4"));
        assert_eq!(native.session_database_name.as_deref(), Some("session-default"));
        assert_eq!(native.request_database_id.as_deref(), expected);
    }
    let sql = sql::metadata(IdentityDetail::Endpoint, sql::RequestFields::COMMON);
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
        let record = rows::record(&row).unwrap().unwrap();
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
        assert!(rows::record(&row).is_err());
    }
}

fn idle_connection_row(visible: Val, count: Val, id: Val, connected: Val) -> NativeRow {
    let row = census_row(55, None, "Sleeping");
    let mut columns = row.columns().map(|(n, v)| (n, v.clone())).collect::<Vec<_>>();
    columns.extend([
        ("idle_connection_scope", Val::Bool(true)),
        ("idle_connection_visibility", visible),
        ("idle_connection_candidates", count),
        ("idle_connection_id", id),
        ("idle_connected_without_offset", connected),
    ]);
    NativeRow::of(&columns)
}
fn connection(row: &MssqlActivityPoint) -> Option<&MssqlIdleSessionConnection> {
    row.session_context.as_deref()?.native.as_deref()?.idle_connection.as_ref()
}
#[tokio::test]
async fn explicit_census_adds_idle_primary_connection_without_changing_live_or_request_selection() {
    let native = idle_connection_row(
        Val::Bool(true),
        Val::Int(1),
        Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into()),
        Val::Text("2019-01-01T00:00:00".into()),
    );
    let mut source = baseline_reader(vec![native]);
    let frame = crate::activity::reads::held::census::capture(&mut source, None).await.unwrap();
    assert!(matches!(connection(&frame.rows[0]), Some(MssqlIdleSessionConnection::Observed { .. })));
    assert!(frame.rows[0].idle && frame.rows[0].key.request.is_none() && frame.rows[0].statement_identity.is_none());
    assert_eq!(source.query_count(), 3);
    let query = sql::census_metadata(
        IdentityDetail::Endpoint,
        sql::RequestFields::COMMON,
        &crate::activity::reads::held::census_scope::CensusScope::Database,
    );
    assert!(query.contains("IF @idle_connection_scope=1 AND @idle_connection_visibility=1"));
    assert!(query.contains("CASE WHEN COUNT_BIG(*)=1 THEN 1 ELSE 2 END AS candidates"));
    assert!(query.contains("GROUP BY c.session_id"));
    assert!(
        query.contains("c.parent_connection_id IS NULL") && query.contains("c.most_recent_session_id=c.session_id")
    );
    assert!(query.contains("COALESCE(roles.has_request,0)=0"));
    assert!(query.contains("(observed.session_id,1,0,0)"));
    assert!(
        !query.contains("current_request.database_id"),
        "foreign-database current requests must withhold idle identity"
    );
    assert!(!query.contains("COALESCE(r.connection_id"));
    let ordinary = sql::metadata(IdentityDetail::Endpoint, sql::RequestFields::COMMON);
    assert!(!ordinary.contains("idle_connection") && !ordinary.contains("sys.dm_exec_connections"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[test]
fn idle_primary_candidates_withhold_ambiguity_missing_and_restricted_without_fabricating_requests() {
    let uuid = || Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into());
    let clock = || Val::Text("2019-01-01T00:00:00".into());
    for (visible, count, id, at, expected) in [
        (Val::Bool(true), Val::Int(0), Val::Null, Val::Null, MssqlIdleSessionConnection::Missing),
        (Val::Bool(true), Val::Int(2), uuid(), clock(), MssqlIdleSessionConnection::Ambiguous),
        (
            Val::Bool(false),
            Val::Null,
            Val::Null,
            Val::Null,
            MssqlIdleSessionConnection::VisibilityUnavailable { permitted: Some(false) },
        ),
        (
            Val::Null,
            Val::Null,
            Val::Null,
            Val::Null,
            MssqlIdleSessionConnection::VisibilityUnavailable { permitted: None },
        ),
    ] {
        let row = rows::record(&idle_connection_row(visible, count, id, at)).unwrap().unwrap();
        assert_eq!(connection(&row.facts), Some(&expected));
        assert!(row.current_locator().is_none() && row.facts.request_counters.is_none());
    }
    for (count, id, at) in [
        (Val::Int(3), uuid(), clock()),
        (Val::Int(1), Val::Null, clock()),
        (Val::Int(1), uuid(), Val::Null),
        (Val::Int(0), uuid(), clock()),
        (Val::Int(1), Val::Text("not-a-native-guid".into()), clock()),
    ] {
        assert!(rows::record(&idle_connection_row(Val::Bool(true), count, id, at)).is_err());
    }
}
#[test]
fn selected_database_request_absence_does_not_authorize_idle_connection_with_a_foreign_current_request() {
    let native = idle_connection_row(
        Val::Bool(true),
        Val::Int(1),
        Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into()),
        Val::Text("2019-01-01T00:00:00".into()),
    );
    let foreign = replace(
        &native,
        &[
            ("no_current_request", Val::Int(0)),
            ("state", Val::Text("running".into())),
            ("native_session_state", Val::Text("Running".into())),
        ],
    );
    let row = rows::record(&foreign).unwrap().unwrap();
    assert!(row.facts.key.request.is_none() && !row.facts.idle);
    assert!(connection(&row.facts).is_none());
    assert!(row.current_locator().is_none());
    let mut active = census_row(55, Some(1), "Running");
    let mut columns = active.columns().map(|(n, v)| (n, v.clone())).collect::<Vec<_>>();
    columns.extend(
        native
            .columns()
            .filter(|(name, _)| name.starts_with("idle_connection") || *name == "idle_connected_without_offset")
            .map(|(n, v)| (n, v.clone())),
    );
    active = NativeRow::of(&columns);
    let row = rows::record(&active).unwrap().unwrap();
    assert!(connection(&row.facts).is_none());
    let query = sql::census_metadata(
        IdentityDetail::AzureDatabase,
        sql::RequestFields::COMMON,
        &crate::activity::reads::held::census_scope::CensusScope::Database,
    );
    assert!(query.contains("IS_SRVROLEMEMBER('##MS_ServerStateReader##')"));
    assert!(query.contains("@idle_connection_scope bit=0,@idle_connection_visibility bit=NULL"));
    assert!(!query.contains("sys.dm_exec_connections"));
    assert_eq!(query.matches("FROM sys.dm_exec_sessions s").count(), 1);
    assert!(query.contains("PARTITION BY st.session_id"));
    // Joined as it is, the view has a row per database, and the sort of them asks for a grant from the queue for large ones.
    assert_eq!(query.matches("sys.dm_tran_database_transactions").count(), 1);
    assert!(query.contains("sys.dm_tran_database_transactions d\n") && query.contains("GROUP BY d.transaction_id) dt"));
    assert!(!query.contains("WHERE st.session_id=s.session_id"));
    assert!(
        !crate::activity::reads::held::visibility::connections()
            .split("THEN")
            .nth(1)
            .unwrap()
            .contains("HAS_PERMS_BY_NAME(NULL,NULL")
    );
}

#[test]
fn azure_and_unknown_request_population_scope_never_become_idle_connection_permission() {
    for scope in [Val::Bool(false), Val::Null] {
        let row = idle_connection_row(Val::Null, Val::Null, Val::Null, Val::Null);
        let row = replace(&row, &[("idle_connection_scope", scope)]);
        let record = rows::record(&row).unwrap().unwrap();
        assert_eq!(connection(&record.facts), Some(&MssqlIdleSessionConnection::ScopeUnavailable));
        let changed = replace(&row, &[("idle_connection_visibility", Val::Bool(true))]);
        assert!(rows::record(&changed).is_err());
    }
}

#[tokio::test]
async fn same_census_reader_retains_unrelated_idle_pool_sessions_and_native_completion_age_without_sql_enrichment() {
    let idle = census_row(55, None, "Sleeping");
    let mut reader = reader(vec![Ok(vec![idle])], IdentityDetail::Endpoint);
    let baseline = reader.observe_census_baseline().await.unwrap();
    assert_eq!(reader.query_count(), 1);
    let [row] = baseline.frame.records.as_slice() else { panic!("one observed idle user session") };
    assert!(row.facts.idle && row.facts.key.request.is_none());
    assert_eq!(row.facts.open_transactions, Some(0));
    assert!(row.facts.wait.is_none());
    let context = row.facts.session_context.as_deref().unwrap();
    assert_eq!(context.last_request_end_age_ms, Some(culprit_model::Counter::new(60_000)));
    assert_eq!(row.facts.session_counters.physical_reads, Some(culprit_model::Counter::new(100)));
    assert_eq!(row.facts.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(reader.session().calls[0].limit, 501);
    assert!(matches!(
        reader.session().calls[0].parameters.as_slice(),
        [SqlParameter::Integer(501), SqlParameter::Integer(1)]
    ));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.query_count(), 1);
}

#[test]
fn a_backup_is_maintenance_by_its_command_also_without_its_text_and_in_the_archive() {
    for (command, is_maintenance) in [("BACKUP DATABASE", true), ("SELECT", false)] {
        let row = replace(&census_row(42, Some(0), "Running"), &[("command", Val::Text(command.into()))]);
        let mut point = rows::record(&row).unwrap().unwrap().into_redacted_point();
        assert!(!point.statement.is_available());
        assert_eq!(point.is_maintenance(), is_maintenance, "{command}");
        point.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar);
        assert_eq!(point.is_maintenance(), is_maintenance, "{command} in the archive");
    }
}
