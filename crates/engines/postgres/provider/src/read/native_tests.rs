//! Read safety on the existing owned loopback PostgreSQL fixture, never on a user-supplied database.
use super::*;
use crate::connect::Connector;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::activity::{ActivityBlockingStatus, PreviousRequest};
use culprit_protocol::text_query::MeteredQuery as _;

use culprit_postgres_knowledge::family::settings::SettingsRead;

#[path = "../../../../../../tests/support/lost_read.rs"]
mod lost_read;
#[path = "../../../../../../tests/support/session_settings.rs"]
mod session_settings;

use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
};
use std::time::Duration;

pub(crate) fn spec() -> ConnectionSpec {
    let database = std::env::var("CULPRIT_PREVIEW_PG_DATABASE").expect("owned provider fixture database");
    assert!(matches!(database.as_str(), "culprit_smoke" | "culprit_timescale"));
    ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_PREVIEW_PG_PORT").unwrap().parse().unwrap()),
        database: Some(database),
        user: Some("postgres".into()),
        password: Some(std::env::var("CULPRIT_PREVIEW_PG_PASSWORD").unwrap().into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    }
}
/// A database of its own on the same server. The image of TimescaleDB puts tables into each new one, and this has none.
async fn own_database(name: &str) -> (ConnectionSpec, impl AsyncFn() -> tokio_postgres::Client) {
    let create = format!("/* culprit */ CREATE DATABASE {name} TEMPLATE template0");
    client().await.batch_execute(&create).await.unwrap();
    let spec = ConnectionSpec { database: Some(name.into()), ..spec() };
    let connector = crate::wire::connector(&spec, crate::DRIVER.owner()).unwrap();
    (spec, async move || connector.connect_unconfigured().await.unwrap().into_fixture_client())
}
async fn drop_database(name: &str) {
    let drop = format!("/* culprit */ DROP DATABASE {name} WITH (FORCE)");
    client().await.batch_execute(&drop).await.unwrap();
}
pub(crate) fn connector() -> Connector {
    let roster = crate::DRIVER.roster();
    {
        let owner = roster.require(&culprit_postgres_portable::ID).unwrap();
        crate::wire::connector(&spec(), owner)
    }
    .unwrap()
}
fn session(budget: CollectionBudget) -> ReadSession {
    ReadSession::new(connector(), budget)
}

/// Keep another scan connection open so this does not depend on the catalog
/// reader winning a race with the posture read.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn the_transport_census_counts_a_plain_tcp_client_but_no_culprit_readers() {
    use crate::{PostgresProvider, connect::COLLECTOR};
    use culprit_model::snapshot_options::SnapshotOptions;

    let provider = PostgresProvider::new(&spec()).unwrap();
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let peer = connector().connect_settled_for(COLLECTOR, Duration::from_secs(60)).await.unwrap();
    let read = || provider.acquire("transport census", &options);
    let with_scan_peer = Box::pin(read()).await;
    // An unlabelled client using the same role and database must still count.
    peer.client().batch_execute("SET application_name = ''").await.unwrap();
    let with_client = Box::pin(read()).await;
    peer.close(()).await.unwrap();
    assert_eq!(with_scan_peer.unwrap().posture.unencrypted_sessions, Some(0));
    assert_eq!(with_client.unwrap().posture.unencrypted_sessions, Some(1));
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn interactive_transport_loss_cannot_claim_quiet_shutdown() {
    let roster = crate::DRIVER.roster();
    use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
    use std::sync::Arc;
    struct Route(std::net::SocketAddr);
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, _: &str, _: u16) -> culprit_model::Result<ConnectionEndpoint> {
            Ok(ConnectionEndpoint::new(self.0))
        }
    }
    let mut spec = spec();
    let backend = ("127.0.0.1", spec.port.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    spec.transport = Some(Arc::new(Route(listener.local_addr().unwrap())));
    let (cut, disconnect) = tokio::sync::oneshot::channel::<()>();
    let proxy = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut server = tokio::net::TcpStream::connect(backend).await.unwrap();
        tokio::select! {
            _ = disconnect => {},
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {},
        }
    });
    let routed = {
        let owner = roster.require(&culprit_postgres_portable::ID).unwrap();
        crate::wire::connector(&spec, owner)
    }
    .unwrap();
    let client = routed.connect_unsettled_for_test(crate::connect::COLLECTOR).await.unwrap();
    let pid: i32 = client.query_one(&crate::rows::tagged("SELECT pg_backend_pid()"), &[]).await.unwrap().get(0);
    let inspector = connector().connect_unsettled_for_test(crate::connect::COLLECTOR).await.unwrap();
    let query = tokio::spawn(async move { client.simple_query(&crate::rows::tagged("SELECT pg_sleep(5)")).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let active = inspector
                .query_one(
                    &crate::rows::tagged(
                        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event='PgSleep')",
                    ),
                    &[&pid],
                )
                .await
                .unwrap()
                .get::<_, bool>(0);
            if active {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    cut.send(()).unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), query).await.unwrap().unwrap().is_err());
    proxy.await.unwrap();
    // This exact backend belongs to the owned fixture and was observed executing our sleep immediately above.
    inspector
        .query(
            &crate::rows::tagged(
                "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE pid=$1 AND wait_event='PgSleep'",
            ),
            &[&pid],
        )
        .await
        .unwrap();
    assert_eq!(routed.source_shutdown(), SourceShutdown::Unconfirmed);
    let error = routed.connect_unsettled_for_test(crate::connect::COLLECTOR).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn scan_rows_are_bounded_and_drained_before_the_next_source_runs() {
    let client = connector().connect_unsettled_for_test(crate::connect::COLLECTOR).await.unwrap();
    for (sql, reason) in [
        (
            format!("SELECT i FROM pg_catalog.generate_series(1,{}) i", culprit_model::limits::MAX_RESULT_ROWS + 1),
            CollectionStop::RowLimit,
        ),
        (
            format!("SELECT repeat('x',{}) AS oversized", culprit_model::limits::MAX_RESULT_BYTES + 1),
            CollectionStop::ByteLimit,
        ),
    ] {
        assert_eq!(CollectionStop::from_error(&crate::rows::query(&client, &sql).await.unwrap_err()), reason);
        let rows = crate::rows::query(&client, "SELECT 42 AS answer").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].string("answer"), "42");
    }
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_setup_and_results_keep_read_only_budgets_exact_values_and_unknowns() {
    let mut reader = session(CollectionBudget::default());
    let row = reader.query("SELECT current_setting('default_transaction_read_only') AS ro, current_setting('max_parallel_workers_per_gather') AS parallel, current_setting('work_mem') AS memory, current_setting('jit') AS jit, 9007199254740993::bigint AS exact, NULL::bigint AS unknown", 1).await.unwrap().remove(0);
    assert_eq!(row.string("ro"), "on");
    assert_eq!(row.string("parallel"), "0");
    assert_eq!(row.string("memory"), "4MB");
    assert_eq!(row.string("jit"), "off");
    assert_eq!(row.string("exact"), "9007199254740993");
    assert_eq!(row.value("unknown"), Some(None));
    assert_eq!(reader.queries(), 2, "setup is an owned, counted native task too");
    let error = reader
        .query("INSERT INTO public.smoke_rows(id,value) VALUES (-900123,42)", 0)
        .await
        .expect_err("writes must be refused");
    assert_ne!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(
        reader.query("SELECT count(*) AS n FROM public.smoke_rows WHERE id=-900123", 1).await.unwrap()[0].string("n"),
        "0"
    );
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let metrics = reader.metrics().unwrap();
    assert!(metrics.is_valid());
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.templates.iter().map(|metric| metric.failures).sum::<u32>(), 1);
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_row_and_byte_limits_never_accept_a_truncated_response_as_a_complete_read() {
    for (sql, rows, reason) in [
        ("SELECT i, repeat('x', 1024) AS text FROM pg_catalog.generate_series(1,10000) i", 2, CollectionStop::RowLimit),
        ("SELECT repeat('x', 5000) AS text", 10, CollectionStop::ByteLimit),
    ] {
        let connection = connector();
        let mut reader =
            ReadSession::new(connection.clone(), CollectionBudget { page_bytes: 4096, ..Default::default() });
        let pid = reader.query("SELECT pg_catalog.pg_backend_pid() AS pid", 1).await.unwrap()[0].string("pid");
        assert!(!pid.is_empty());
        assert_eq!(reader.connection_generation(), Some(1));
        let error = reader.query(sql, rows).await.expect_err("bounded read");
        assert_eq!(CollectionStop::from_error(&error), reason);
        assert_limited_session(&mut reader, &pid).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let metrics = reader.metrics().unwrap();
        assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
        let mut stops = metrics.templates.iter().flat_map(|metric| &metric.stop_causes);
        let stop = stops.next().expect("native limit recorded");
        assert_eq!((stop.reason, stop.tasks), (reason, 1));
        assert!(stops.next().is_none());

        // The confirmed stop must leave the connector ready for a new, independently owned read.
        let mut next = ReadSession::new(connection, CollectionBudget::default());
        assert_eq!(next.query("SELECT 42 AS n", 1).await.unwrap()[0].string("n"), "42");
        assert_eq!(next.close().await, SourceShutdown::Quiescent);
    }
}

async fn assert_limited_session(reader: &mut ReadSession, original_pid: &str) {
    // ReadyForQuery can arrive in the same poll as the limit. Only that fully drained,
    // uninterrupted connection may be reused. A pending response forces cancellation and retirement.
    let held = reader.connection_generation();
    let dispatched = reader.queries();
    let probe = reader.query("SELECT pg_catalog.pg_backend_pid() AS pid, 42 AS n", 1).await;
    if held.is_some() {
        let rows = probe.unwrap();
        assert_eq!(rows[0].string("n"), "42");
        assert_eq!(rows[0].string("pid"), original_pid);
        assert_eq!(reader.connection_generation(), Some(1));
        assert_eq!(reader.queries(), dispatched + 1);
    } else {
        let error = probe.expect_err("an interrupted reader cannot open a replacement connection");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.connection_generation(), None);
        assert_eq!(reader.queries(), dispatched);
    }
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_errors_and_late_result_errors_drain_ready_before_follow_up_reads() {
    let mut reader = session(CollectionBudget::default());
    for sql in ["SELECT 1/0", "SELECT 1 AS prefix; SELECT 1/0"] {
        let error = reader.query(sql, 10).await.expect_err("no successful prefix may hide a late error");
        assert_ne!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(reader.query("SELECT 7 AS n", 1).await.unwrap()[0].string("n"), "7");
    }
    // The server refuses these two before they begin to run.
    for sql in [
        "SELECT culprit_has_no_such_function($1::text[])",
        "SELECT 1 FROM pg_catalog.no_such_table WHERE $1::text[] IS NULL",
    ] {
        let error = reader
            .query_array_rows(sql, culprit_pgwire_host::ArrayParameter::Text(vec!["a".into()]), 1)
            .await
            .unwrap_err();
        assert_ne!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(reader.query("SELECT 7 AS n", 1).await.unwrap()[0].string("n"), "7");
        assert_eq!(reader.connection_generation(), Some(1));
    }
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_timeout_is_confirmed_by_the_original_response_not_by_sending_cancel() {
    super::native_acceptance::timeout_confirmed(&connector()).await;
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_dropped_callers_cannot_admit_replacement_reads_before_owned_cleanup() {
    super::native_acceptance::dropped_caller_confirmed(&connector()).await;
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_disconnect_without_ready_poisoning_blocks_the_next_source_without_a_new_connection() {
    let connection = connector();
    let mut reader = ReadSession::new(connection.clone(), CollectionBudget::default());
    let pid = reader.query("SELECT pg_catalog.pg_backend_pid() AS pid", 1).await.unwrap()[0]
        .string("pid")
        .parse::<i32>()
        .unwrap();
    let admin = connection.connect_unsettled_for_test(crate::connect::INTERACTIVE).await.unwrap();
    let read = tokio::spawn(async move {
        let result = reader.query("SELECT pg_catalog.pg_sleep(30)", 1).await;
        (reader, result)
    });
    until_sessions(&admin, &format!("pid={pid} AND wait_event='PgSleep'"), 1).await;
    admin.simple_query(&crate::rows::tagged(&format!("SELECT pg_catalog.pg_terminate_backend({pid})"))).await.unwrap();
    let (mut reader, result) = read.await.unwrap();
    assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    let default_spec = culprit_protocol::connection::ConnectionSpec::default();
    let provider = crate::PostgresProvider {
        freshness: Default::default(),
        executor: crate::SqlExecutor::with_connector(&default_spec, connection.clone()),
        connector: connection.clone(),
        environment: default_spec.environment,
        last_statements: Default::default(),
        seen: Default::default(),
        followed: Default::default(),
    };
    assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed);
    let mut next = ReadSession::new(connection, CollectionBudget::default());
    assert_eq!(
        CollectionStop::from_error(&next.query("SELECT 42", 1).await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(next.queries(), 0);
}
async fn client() -> tokio_postgres::Client {
    connector().connect_unconfigured().await.unwrap().into_fixture_client()
}

/// From PostgreSQL 14 on, a server says since when a session waits for a lock.
async fn dates_lock_waits(client: &tokio_postgres::Client) -> bool {
    let sql = "/* culprit */ SELECT current_setting('server_version_num')::int >= 140000";
    client.query_one(sql, &[]).await.unwrap().get(0)
}

/// Waits until this is the number of sessions with such a row in `pg_stat_activity`. The observer has no transaction open,
/// because inside of one it would always see the same rows.
async fn until_sessions(observer: &tokio_postgres::Client, such: &str, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let count = format!("/* culprit */ SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE {such}");
    loop {
        let seen: i64 = observer.query_one(&count, &[]).await.unwrap().get(0);
        if seen == expected as i64 {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "{seen} and not {expected} sessions with {such}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
const WAITS: &str = "wait_event_type='Lock'";

/// Passes the questions of a read on and keeps their texts.
struct Recorder {
    reader: ReadSession,
    sent: Vec<String>,
}

#[async_trait::async_trait]
impl culprit_protocol::text_query::QueryRead for Recorder {
    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }
    fn connection_ended(&self) -> bool {
        self.reader.connection_ended()
    }
    async fn query(
        &mut self,
        sql: &str,
        limit: usize,
    ) -> culprit_model::Result<Vec<culprit_protocol::text_query::Row>> {
        self.sent.push(sql.to_owned());
        self.reader.query(sql, limit).await
    }
}

/// How often each part of a plan that goes through the server's locks ran.
fn lock_reads(plan: &serde_json::Value) -> Vec<u64> {
    match plan {
        serde_json::Value::Object(node) => {
            let reads_locks = node.get("Function Name").is_some_and(|name| name == "pg_lock_status");
            let own = reads_locks.then(|| node["Actual Loops"].as_u64().unwrap());
            own.into_iter().chain(node.values().flat_map(lock_reads)).collect()
        }
        serde_json::Value::Array(nodes) => nodes.iter().flat_map(lock_reads).collect(),
        _ => vec![],
    }
}

/// Nobody can take or release a lock while the server goes through its locks. So a poll of a healthy server mustn't ask
/// for that, and a poll with many waiting sessions asks for it once. Only the server can say what it really ran.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_poll_goes_through_the_locks_once_if_somebody_waits_and_never_otherwise() {
    let holder = client().await;
    let run = |sql| holder.batch_execute(sql);
    run("/* culprit */ CREATE TABLE public.lock_reads (id int PRIMARY KEY, value int); INSERT INTO public.lock_reads VALUES (1, 0)")
        .await
        .unwrap();
    let dated = dates_lock_waits(&holder).await;
    // A transaction keeps the list of sessions that it saw first, so the holder can't look for later ones.
    let observer = client().await;
    let budget = CollectionBudget::default();
    let mut poll = Recorder { reader: session(budget.clone()), sent: vec![] };
    culprit_postgres_knowledge::reads::activity::capture(
        &mut poll,
        "127.0.0.1",
        spec().port.unwrap(),
        &budget,
        None,
        None,
    )
    .await
    .unwrap();
    let Recorder { mut reader, sent } = poll;
    let sessions: Vec<_> = sent.iter().filter(|sql| sql.contains(" AS rows_in_scope")).collect();
    let [sessions] = sessions.as_slice() else { panic!("one question reads the sessions: {sent:#?}") };

    let mut waiting = Vec::new();
    for waiters in [0, 1, 3] {
        while waiting.len() < waiters {
            let waiter = client().await;
            waiting.push(tokio::spawn(async move {
                waiter.batch_execute("/* culprit */ UPDATE public.lock_reads SET value=2").await
            }));
        }
        until_sessions(&observer, WAITS, waiters).await;
        let plan = reader.query(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {sessions}"), 1).await.unwrap();
        let plan = serde_json::from_str(&plan[0].string("QUERY PLAN")).unwrap();
        let expected = if dated { vec![u64::from(waiters > 0)] } else { vec![] };
        assert_eq!(lock_reads(&plan), expected, "with {waiters} waiting sessions: {plan:#}");
        if waiters == 0 {
            run("BEGIN; /* culprit */ UPDATE public.lock_reads SET value=1").await.unwrap();
        }
    }
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    run("ROLLBACK").await.unwrap();
    for waiter in waiting {
        waiter.await.unwrap().unwrap();
    }
    run("/* culprit */ DROP TABLE public.lock_reads").await.unwrap();
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_poll_keeps_the_waiting_sessions_of_a_crowded_server_and_says_how_long_they_wait() {
    let holder = client().await;
    let run = |sql| holder.batch_execute(sql);
    run("/* culprit */ CREATE TABLE public.crowded (id int PRIMARY KEY, value int); INSERT INTO public.crowded VALUES (1, 0)")
        .await
        .unwrap();
    let dated = dates_lock_waits(&holder).await;
    run("BEGIN").await.unwrap();
    run("/* culprit */ UPDATE public.crowded SET value=1").await.unwrap();
    let holder_pid = holder.query_one("/* culprit */ SELECT pg_catalog.pg_backend_pid()", &[]).await.unwrap();
    let holder_pid = holder_pid.get::<_, i32>(0).to_string();
    run("/* culprit */ SELECT 'the last one'").await.unwrap();
    let mut waiting = Vec::new();
    for _ in 0..14 {
        let waiter = client().await;
        waiting.push(tokio::spawn(async move {
            waiter.batch_execute("/* culprit */ UPDATE public.crowded SET value=2").await
        }));
    }
    // The crowd comes after them, so a server that lists its newest sessions first would leave them out.
    let mut crowd = Vec::new();
    for _ in 0..12 {
        crowd.push(client().await);
    }
    until_sessions(&crowd[0], WAITS, waiting.len()).await;
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let budget = CollectionBudget { max_snapshot_rows: 13, ..Default::default() };
    let mut reader = session(budget.clone());
    let port = spec().port.unwrap();
    let poll =
        culprit_postgres_knowledge::reads::activity::capture(&mut reader, "127.0.0.1", port, &budget, None, None)
            .await
            .unwrap();
    for waiter in &poll.frame.rows {
        assert_eq!(waiter.waiting_on_lock, Some(true));
        let wait = waiter.wait.as_ref().unwrap();
        let waited = wait.elapsed_ms.map(|ms| ms.get());
        assert_eq!(waited.is_some_and(|ms| (1_000..60_000).contains(&ms)), dated, "{waited:?}");
        assert_eq!(wait.identified_resources.len(), usize::from(dated), "{wait:?}");
    }
    assert_eq!(poll.frame.rows.len(), 13, "the poll has no place for the holder");
    let poll = poll.with_last_question(&mut reader, None).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(poll.snapshot.coverage.unread_blockers, []);
    // One session waits for the holder's transaction. The others stand behind it, for the row.
    let owners = |row: &culprit_postgres_knowledge::family::activity_point::BackendPoint| {
        let owners = row.wait.iter().flat_map(|wait| &wait.owners);
        owners.filter_map(|owner| owner.session()).map(|session| session.id).collect::<Vec<_>>()
    };
    let behind_holder = poll.rows.iter().find(|row| owners(row).contains(&holder_pid));
    assert!(behind_holder.is_some_and(|row| row.blocking_status == ActivityBlockingStatus::Known));
    let owner = poll.rows.iter().find(|row| row.key.session.id == holder_pid).expect("the holder took a place");
    assert!(owner.idle && owner.key.transaction.is_some());
    let Some(PreviousRequest::Statement { text: DefinitionPayload::Available { text, .. } }) = &owner.previous else {
        panic!("{:?}", owner.previous)
    };
    assert!(text.contains("SELECT") && !text.contains("UPDATE"), "{text}");
    let listed = poll.rows.iter().filter(|row| row.waiting_on_lock == Some(true)).count();
    assert_eq!((poll.snapshot.counted.waiting_for_lock, listed), (Some(14), 12), "one gave its place to the holder");
    let counted = poll.snapshot.counted;
    assert!(
        counted.running.is_some_and(|running| running >= 14) && counted.waiting.is_some_and(|waiting| waiting >= 14)
    );
    assert_eq!(counted.idle_in_transaction, None, "the holder was read later than it was counted");
    assert!(poll.snapshot.is_valid() && poll.snapshot.native_rows >= 27 && poll.snapshot.observations == 13);
    assert_eq!(poll.snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    run("ROLLBACK").await.unwrap();
    for waiter in waiting {
        waiter.await.unwrap().unwrap();
    }
    run("/* culprit */ DROP TABLE public.crowded").await.unwrap();
}

/// The last session to connect has the highest number, and here the oldest transaction.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn the_oldest_transaction_with_too_many_subtransactions_is_in_a_list_without_room_for_all() {
    use culprit_postgres_knowledge::{
        reads::native::{activity::transaction_metadata, metadata},
        transaction_metadata::MAX_TRANSACTION_METADATA_BACKENDS,
    };
    let mut sessions = Vec::new();
    for _ in 0..=MAX_TRANSACTION_METADATA_BACKENDS {
        sessions.push(client().await);
    }
    let pid = "/* culprit */ SELECT pg_catalog.pg_backend_pid()";
    let mut pids = Vec::new();
    // A process lists 64 of them. For more, everybody has to ask the server's table of subtransactions.
    for session in sessions.iter().rev() {
        let fills = "/* culprit */ BEGIN; CREATE TEMP TABLE filled (id int) ON COMMIT DROP;
             DO $$ BEGIN FOR number IN 1..70 LOOP
                 BEGIN INSERT INTO filled VALUES (number); EXCEPTION WHEN division_by_zero THEN NULL; END;
             END LOOP; END $$";
        session.batch_execute(fills).await.unwrap();
        pids.push(session.query_one(pid, &[]).await.unwrap().get::<_, i32>(0).to_string());
    }
    let waiting = client().await;
    let focus: i32 = waiting.query_one(pid, &[]).await.unwrap().get(0);
    let mut reader = session(CollectionBudget::default());
    let meta = metadata::read(&mut reader, "127.0.0.1", spec().port.unwrap()).await.unwrap();
    let most = MAX_TRANSACTION_METADATA_BACKENDS;
    let read = transaction_metadata::read(&mut reader, &meta, focus as u32, most).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(read.limited);
    let listed: Vec<_> = read.caches.iter().map(|cache| cache.actor.key.session.id.clone()).collect();
    pids.insert(0, focus.to_string());
    assert_eq!(listed, pids[..most], "the session that waits, and then the oldest transactions");
    for session in sessions {
        session.batch_execute("ROLLBACK").await.unwrap();
    }
}

/// A subscription that fills the same table writes the same rows again. With many sessions there, the answer must still name
/// it. One that is disabled writes nothing, so it takes the place of no session.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn another_subscription_is_named_however_many_sessions_write_to_its_table() {
    use culprit_postgres_knowledge::{
        replication_errors::PostgresSubscriptionConflict,
        subscription_writers::{MAX_SUBSCRIPTION_WRITERS, ROWS, StoppedSubscription, SubscriptionWriters, query},
    };
    use culprit_protocol::text_query::ArrayParameter;
    let admin = client().await;
    admin
        .batch_execute(
            "/* culprit */ CREATE TABLE public.filled_twice (id int);
             CREATE PUBLICATION filled FOR TABLE public.filled_twice",
        )
        .await
        .unwrap();
    // Nobody can enable a subscription without a slot. This one never starts, because its slot doesn't exist.
    for (name, slot) in [
        ("asked_about", "slot_name=NONE, enabled=false"),
        ("disabled_one", "slot_name=NONE, enabled=false"),
        ("also_fills_it", "slot_name='missing_slot', enabled=true"),
    ] {
        let subscription = format!(
            "CREATE SUBSCRIPTION {name} CONNECTION 'host=/var/run/postgresql dbname={} user=postgres'
             PUBLICATION filled WITH (create_slot=false, {slot}, copy_data=false)",
            spec().database.unwrap()
        );
        admin.batch_execute(&subscription).await.unwrap();
    }
    let mut writing = Vec::new();
    for id in 0..=MAX_SUBSCRIPTION_WRITERS {
        let writer = client().await;
        let write = format!("/* culprit */ BEGIN; INSERT INTO public.filled_twice VALUES ({id})");
        writer.batch_execute(&write).await.unwrap();
        writing.push(writer);
    }
    let counted = culprit_postgres_knowledge::family::iso_micros("pg_catalog.clock_timestamp()");
    let row = (admin.query_one(
        &format!(
            "/* culprit */ SELECT oid::text,{counted} FROM pg_catalog.pg_subscription WHERE subname='asked_about'"
        ),
        &[],
    ))
    .await
    .unwrap();
    let asked = StoppedSubscription {
        id: row.get(0),
        name: "asked_about".into(),
        conflicts: vec![PostgresSubscriptionConflict::InsertExists],
        counted_at: row.get(1),
    };
    let mut reader = session(CollectionBudget::default());
    let values = ArrayParameter::Text(vec![asked.id.clone(), asked.counted_at.clone()]);
    let rows = reader.query_array_rows(&query(), values, ROWS).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    drop(writing);
    // Otherwise the server would look for the slot before it drops the subscription.
    for statement in ["DISABLE", "SET (slot_name=NONE)"] {
        admin.batch_execute(&format!("ALTER SUBSCRIPTION also_fills_it {statement}")).await.unwrap();
    }
    for name in ["asked_about", "disabled_one", "also_fills_it"] {
        admin.batch_execute(&format!("DROP SUBSCRIPTION {name}")).await.unwrap();
    }
    admin.batch_execute("/* culprit */ DROP PUBLICATION filled; DROP TABLE public.filled_twice").await.unwrap();
    let (writers, coverage) =
        SubscriptionWriters::decode(asked, &rows, culprit_postgres_portable::PROFILE.grammar()).unwrap();
    let others: Vec<_> = writers.subscriptions.iter().map(|other| other.name.as_str()).collect();
    assert_eq!(others, ["also_fills_it"]);
    assert_eq!(
        writers.sessions.len(),
        MAX_SUBSCRIPTION_WRITERS - 1,
        "only the enabled subscription has one of the places"
    );
    assert!(!coverage.complete_scope, "{coverage:?}");
}

/// A server that writes a lot of log or many temporary files has trouble with a statement that may take no time worth
/// mentioning.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn a_scan_lists_who_writes_the_most_log_and_temporary_files_however_short_it_ran() {
    // A reset would take the statements of the other tests from the server.
    let (spec, connect) = own_database("busy_statements").await;
    let admin = connect().await;
    admin.batch_execute("CREATE EXTENSION pg_stat_statements; SET work_mem = '64kB'").await.unwrap();
    for columns in 1..=12 {
        let slow = format!("/* culprit */ SELECT pg_catalog.pg_sleep(0.3){}", ",1".repeat(columns));
        admin.batch_execute(&slow).await.unwrap();
    }
    for short in [
        "SELECT pg_catalog.pg_logical_emit_message(false, 'culprit', pg_catalog.repeat('x', 1000000))",
        "SELECT count(*) FROM (SELECT n FROM pg_catalog.generate_series(1, 20000) n ORDER BY n DESC) sorted",
    ] {
        admin.batch_execute(&format!("/* culprit */ {short}")).await.unwrap();
    }
    let options = culprit_model::snapshot_options::SnapshotOptions { top_queries: 10, plans: 0, ..Default::default() };
    let provider = crate::PostgresProvider::new(&spec).unwrap();
    let scan = Box::pin(provider.acquire("places of statements", &options)).await.unwrap();
    drop(admin);
    drop_database("busy_statements").await;
    let listed: Vec<_> = scan.workload.as_ref().unwrap().queries.iter().map(|query| query.text.as_str()).collect();
    let with = |part: &str| listed.iter().filter(|text| text.contains(part)).count();
    assert_eq!(listed.len(), 10, "{listed:#?}");
    assert_eq!(["pg_logical_emit_message", "generate_series"].map(with), [1; 2], "{listed:#?}");
    assert!(with("pg_sleep") >= 6, "{listed:#?}");
}

/// A session takes 10,000 rows, or fewer if they have more than 8 MiB, and this database has more tables and indexes. The
/// report needs the large ones, and the small one whose ages can stop the server.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn a_scan_keeps_the_oldest_and_the_largest_of_more_tables_than_it_can_read() {
    use crate::PostgresProvider;
    use culprit_model::{
        SourceState,
        coverage::{source_outcome, sources},
        snapshot_options::SnapshotOptions,
    };
    const SMALL: usize = 10_500;
    let (spec, connect) = own_database("many_tables").await;
    let (first, second) = (connect().await, connect().await);
    let run = async |on: &tokio_postgres::Client, sql: &str| on.batch_execute(&crate::rows::tagged(sql)).await.unwrap();
    // It is the first table, so its number is the lowest, and the only one from before this multixact.
    run(&first, "CREATE TABLE oldest (id int PRIMARY KEY); INSERT INTO oldest VALUES (1)").await;
    for session in [&first, &second] {
        run(session, "BEGIN").await;
        run(session, "SELECT FROM oldest FOR KEY SHARE").await;
    }
    for session in [&first, &second] {
        run(session, "COMMIT").await;
    }
    // A transaction holds a lock on each table that it creates, and the server has room for some thousands.
    for from in (1..=SMALL).step_by(500) {
        let to = from + 499;
        let create = format!(
            "DO $$BEGIN FOR n IN {from}..{to} LOOP
                 EXECUTE 'CREATE TABLE small_'||n||' (id int PRIMARY KEY)'; END LOOP; END$$"
        );
        run(&first, &create).await;
    }
    run(
        &first,
        "CREATE TABLE large (id int PRIMARY KEY, note text);
         INSERT INTO large SELECT n, repeat('x', 100) FROM generate_series(1,5000) n",
    )
    .await;
    run(&first, "ANALYZE large").await;
    let began = std::time::Instant::now();
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let scan = Box::pin(PostgresProvider::new(&spec).unwrap().acquire("many tables", &options)).await;
    let took = began.elapsed();
    drop((first, second));
    drop_database("many_tables").await;

    let parts = scan.unwrap().input.into_parts();
    let fields = parts.base.fields();
    let said = |source: &str| {
        let outcome = source_outcome(&fields.sources, source).unwrap();
        (outcome.state, outcome.reason.as_ref().map(|reason| reason.text().to_owned()))
    };
    let (ages, lists) = (
        said(culprit_postgres_knowledge::PostgresRead::Freeze.source().name),
        [(said(sources::TABLES), fields.tables.len()), (said(sources::INDEXES), fields.indexes.len())],
    );
    println!(
        "a scan of {SMALL} tables took {took:?}: {lists:?}, {} ages: {ages:?}",
        parts.operations.freeze_ages.len()
    );
    for ((state, reason), kept) in lists {
        assert!(state == SourceState::Partial && kept >= 2_500, "{kept}: {reason:?}");
        assert!(reason.unwrap().contains("of the 10,502 rows"));
    }
    let table = |name: &str| fields.tables.iter().find(|table| table.name == name);
    assert!(table("large").unwrap().data_bytes.unwrap() > 400_000.0);
    assert!(table("oldest").is_some(), "it is as small as all the others, and has the lowest number");
    assert!(table(&format!("small_{SMALL}")).is_some(), "nobody knows yet how large a new table gets");
    let index = fields.indexes.iter().find(|index| index.name == "large_pkey").unwrap();
    assert!(index.size_bytes.unwrap() > 100_000.0);

    let oldest = parts.operations.freeze_ages;
    assert_eq!([&*oldest[0].subject, &*oldest[1].subject], ["many_tables", "public.oldest"]);
    assert!(oldest[1].age > oldest[2].age, "{:?}", &oldest[..3]);
    assert_eq!((ages.0, oldest.len()), (SourceState::Partial, 10_000));
    assert!(ages.1.unwrap().contains("of the 10,503 rows"));
}

/// A session takes 10,000 rows, and this database has more columns. The report needs those of its large tables, of the
/// one that statements name instead of its partitions, and of a table that is too new to have a size.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn columns_that_do_not_fit_are_those_of_small_old_tables() {
    let admin = client().await;
    let version: i32 =
        admin.query_one("/* culprit */ SELECT current_setting('server_version_num')::int", &[]).await.unwrap().get(0);
    admin
        .batch_execute(
            "/* culprit */ CREATE SCHEMA many_columns;
             DO $$BEGIN FOR n IN 1..11 LOOP EXECUTE 'CREATE TABLE many_columns.small_'||n||' ('||
                 (SELECT string_agg('c'||c||' int',',') FROM generate_series(1,1000) c)||')'; END LOOP; END$$;
             CREATE TABLE many_columns.large AS SELECT n AS id, repeat('x', 100) AS note FROM generate_series(1,5000) n;
             ANALYZE many_columns.large;
             CREATE TABLE many_columns.in_parts (id int, note text) PARTITION BY RANGE (id);
             CREATE TABLE many_columns.newest (id int, note text)",
        )
        .await
        .unwrap();
    let mut reader = session(CollectionBudget::default());
    let read = culprit_postgres_knowledge::reads::catalog::columns(&mut reader, version as u32).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    admin.batch_execute("/* culprit */ DROP SCHEMA many_columns CASCADE").await.unwrap();
    let (columns, more) = read.into_parts();
    let of =
        |table: &str| columns.iter().filter(|column| column.schema == "many_columns" && column.table == table).count();
    assert!(more, "{} columns", columns.len());
    assert_eq!(["large", "in_parts", "newest"].map(of), [2; 3]);
    assert_eq!(of("small_1"), 0, "the oldest of the small ones");
    assert!(
        (1..=11).all(|n| [0, 1_000].contains(&of(&format!("small_{n}")))),
        "a table has all of its columns or none"
    );
}

/// An insert that waits for a transaction with the same key has a lock on every table that its own transaction wrote.
/// Nothing says which one it waits in, and a wrong name is worse than none.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn a_wait_names_the_written_table_only_if_it_can_be_no_other() {
    let holder = client().await;
    let run = |sql| holder.batch_execute(sql);
    run("/* culprit */ CREATE TABLE public.written_before (id int);
         CREATE TABLE public.with_a_key (id int PRIMARY KEY);
         CREATE TABLE public.in_parts (id int PRIMARY KEY) PARTITION BY RANGE (id);
         CREATE TABLE public.in_parts_low PARTITION OF public.in_parts FOR VALUES FROM (0) TO (10)")
    .await
    .unwrap();
    run("BEGIN").await.unwrap();
    run("/* culprit */ INSERT INTO public.with_a_key VALUES (1); INSERT INTO public.in_parts VALUES (1);
         SELECT pg_catalog.pg_advisory_xact_lock(4711)")
    .await
    .unwrap();
    let before = "INSERT INTO public.written_before VALUES (1)";
    let cases = [
        ("", "INSERT INTO public.with_a_key VALUES (1)", "transactionid", Some("public.with_a_key")),
        ("", "INSERT INTO public.in_parts VALUES (1)", "transactionid", Some("public.in_parts_low")),
        (before, "INSERT INTO public.with_a_key VALUES (1)", "transactionid", None),
        // It wrote a table, but this lock has nothing to do with it.
        (before, "SELECT pg_catalog.pg_advisory_xact_lock(4711)", "advisory", None),
    ];
    let observer = client().await;
    let (mut waiting, mut expected) = (Vec::new(), Vec::new());
    for (before, sql, resource, object) in cases {
        let waiter = client().await;
        let pid: i32 = waiter.query_one("/* culprit */ SELECT pg_catalog.pg_backend_pid()", &[]).await.unwrap().get(0);
        expected.push((pid.to_string(), Some(resource), object));
        let sql = format!("/* culprit */ BEGIN; {before}; {sql}; ROLLBACK");
        waiting.push(tokio::spawn(async move { waiter.batch_execute(&sql).await }));
        until_sessions(&observer, WAITS, waiting.len()).await;
    }
    let listed = crate::PostgresProvider::new(&spec()).unwrap().lock_waits().await.unwrap();
    let mut found: Vec<_> = (listed.waits.iter())
        .map(|lock| (lock.session.clone(), lock.resource.as_deref(), lock.object.as_deref()))
        .collect();
    found.sort();
    expected.sort();
    assert_eq!(found, expected);
    run("ROLLBACK").await.unwrap();
    for waiter in waiting {
        waiter.await.unwrap().unwrap();
    }
    run("/* culprit */ DROP TABLE public.written_before, public.with_a_key, public.in_parts").await.unwrap();
}

/// `pg_locks` has no order. A read with a row limit could keep 512 of the holder's locks and leave out the one that
/// another session waits for.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_lock_queue_names_the_table_and_the_holder_of_many_other_locks() {
    use culprit_postgres_knowledge::reads::native::{activity, metadata};
    use culprit_protocol::activity::{BlockingClosureStatus, NativeRelationLockEdge};
    let holder = client().await;
    if !dates_lock_waits(&holder).await {
        return;
    }
    let run = |sql| holder.batch_execute(sql);
    run("/* culprit */ CREATE TABLE public.queued (id int)").await.unwrap();
    run("BEGIN").await.unwrap();
    run("/* culprit */ LOCK TABLE public.queued IN ACCESS SHARE MODE").await.unwrap();
    run("/* culprit */ DO $$BEGIN FOR n IN 1..600 LOOP EXECUTE 'CREATE TEMP TABLE held_'||n||' (id int)'; END LOOP; END$$")
        .await
        .unwrap();
    let waiter = client().await;
    let waiting =
        tokio::spawn(
            async move { waiter.batch_execute("/* culprit */ ALTER TABLE public.queued ADD note text").await },
        );
    until_sessions(&client().await, WAITS, 1).await;
    let budget = CollectionBudget::default();
    let mut reader = session(budget.clone());
    let meta = metadata::read(&mut reader, "127.0.0.1", spec().port.unwrap()).await.unwrap();
    let mut frame = activity::observe(&mut reader, &meta, &budget).await.unwrap();
    let options = activity::BlockingReadOptions {
        minimum_request_age_ms: 0,
        version: meta.version,
        database_oid: &meta.database_oid,
        max_snapshot_rows: budget.max_snapshot_rows as usize,
    };
    let walk = activity::observe_blocking(&mut reader, &mut frame, options).await.unwrap();
    let limited = activity::blocking::relation_locks::read(&mut reader, &mut frame, meta.version, &walk.asked).await;
    assert!(!limited.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(walk.status, BlockingClosureStatus::Observed);
    let queued = frame.locks.iter().find(|lock| lock.object.as_deref() == Some("public.queued")).expect("the table");
    let point = queued.native.as_deref().unwrap();
    assert!(point.snapshot_rows < 10, "only the locks on that table count: {}", point.snapshot_rows);
    let [owner] = point.blockers.as_slice() else { panic!("{:?}", point.blockers) };
    assert_eq!(point.edge(owner), NativeRelationLockEdge::GrantedConflict);
    run("ROLLBACK").await.unwrap();
    waiting.await.unwrap().unwrap();
    run("/* culprit */ DROP TABLE public.queued").await.unwrap();
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_index_counters_are_dated_by_their_last_reset() {
    use culprit_postgres_knowledge::{probe, reads::catalog};
    let admin = connector().connect_unconfigured().await.unwrap().into_fixture_client();
    let setup = "CREATE TABLE public.counted_indexes (id int PRIMARY KEY, room int, note text,
                     CONSTRAINT counted_room EXCLUDE USING btree (room WITH =));
                 CREATE INDEX counted_note ON public.counted_indexes (note);
                 CREATE INDEX counted_first ON public.counted_indexes (room DESC, note NULLS FIRST);
                 CREATE INDEX counted_last ON public.counted_indexes (room DESC NULLS LAST, note ASC NULLS LAST)";
    admin.batch_execute(&crate::rows::tagged(setup)).await.unwrap();
    let owner = crate::DRIVER.roster().require(&culprit_postgres_portable::ID).unwrap();
    let mut dates = Vec::new();
    for reset in [None, Some("pg_stat_reset()"), Some("pg_stat_reset_single_table_counters('counted_note'::regclass)")]
    {
        if let Some(reset) = reset {
            admin.simple_query(&crate::rows::tagged(&format!("SELECT {reset}"))).await.unwrap();
        }
        let mut reader = session(CollectionBudget::default());
        let row = reader.query(&probe::probe_sql(), 1).await.unwrap().remove(0);
        let probe = probe::decode_probe(&row, "127.0.0.1", owner).probe;
        let indexes = catalog::indexes(&mut reader, &probe).await.unwrap().rows;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let index = |name: &str| indexes.iter().find(|index| index.name == name).unwrap();
        assert_eq!(index("counted_note").opclasses, None);
        assert_eq!(index("counted_first").opclasses.as_deref().unwrap(), ["", "NULLS FIRST"]);
        assert_eq!(index("counted_last").opclasses.as_deref().unwrap(), ["NULLS LAST", ""]);
        assert!(index("counted_room").is_exclusion);
        assert!(!index("counted_note").is_exclusion && !index("counted_indexes_pkey").is_exclusion);
        let since = index("counted_note").counters_since.clone().expect("a start for every counted index");
        assert!(indexes.iter().all(|index| index.reads.is_none() || index.counters_since.as_ref() == Some(&since)));
        dates.push(since);
    }
    // A reset of one index moves the start of all of them, never back.
    assert!(dates[0] < dates[1] && dates[1] < dates[2], "{dates:?}");
    admin.batch_execute(&crate::rows::tagged("DROP TABLE public.counted_indexes")).await.unwrap();
}

fn login(login: lost_read::Login, port: u16) -> Connector {
    let (user, password) = login.credentials();
    let spec = ConnectionSpec { user: Some(user), password: Some(password.into()), port: Some(port), ..spec() };
    crate::wire::connector(&spec, crate::DRIVER.owner()).unwrap()
}
async fn sleep(connector: Connector, journal: std::sync::Arc<dyn SessionJournal>) -> SourceShutdown {
    connector.journal_sessions(journal);
    let budget = CollectionBudget { statement_timeout_ms: 30_000, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget);
    let sql = format!("SELECT pg_sleep({})", lost_read::STATEMENT.as_secs());
    assert!(reader.query(&sql, 1).await.is_err());
    reader.close().await
}
async fn limited(connector: Connector, journal: std::sync::Arc<dyn SessionJournal>, sql: &str) -> SourceShutdown {
    connector.journal_sessions(journal);
    let limit = lost_read::LIMIT.as_millis() as u32;
    let budget = CollectionBudget { statement_timeout_ms: limit, page_bytes: 8 << 20, ..Default::default() };
    let mut reader = ReadSession::new(connector, budget);
    assert!(reader.query(sql, 100_000).await.is_err());
    reader.close().await
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_cut_reads_end_at_the_limit_that_the_server_confirmed() {
    use lost_read::Login::Limited;
    let port = spec().port.unwrap();
    let ask = async |sessions: &RecordedSessions| login(Limited, port).check_lost_read(sessions).await;
    let sleeps = async |port, journal| limited(login(Limited, port), journal, "SELECT pg_sleep(600)").await;
    let sending = lost_read::a_cut_read_ends_at_the_limit_that_its_server_confirmed(port, sleeps, ask).await;
    assert_eq!(sending, Duration::from_secs(60), "the server has no limit of its own");
    // This one sends to a client that no longer reads. The server's own limit for that holds, and nobody waits for a minute.
    let (role, _) = Limited.credentials();
    session_settings::limit_the_sending(connector(), &role, Some(lost_read::SENDING)).await;
    let silent = lost_read::SILENT.as_secs();
    let sql = format!("SELECT pg_sleep({silent})::text UNION ALL SELECT repeat('x', 50000000)");
    let sends = async |port, journal| limited(login(Limited, port), journal, &sql).await;
    let sending = lost_read::a_cut_read_that_sends_ends_at_the_limit_for_sending(port, sends, ask).await;
    assert_eq!(sending, lost_read::SENDING);
    session_settings::limit_the_sending(connector(), &role, None).await;
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_question_about_a_cut_read_is_answered_for_a_login_without_extra_rights() {
    use lost_read::Login::Limited;
    let port = spec().port.unwrap();
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |sessions: &RecordedSessions| login(Limited, port).check_lost_read(sessions).await;
    lost_read::a_cut_read_runs_until_its_server_says_that_it_ended(port, read, ask).await;
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_question_about_the_read_of_another_login_stays_open() {
    use lost_read::Login::Admin;
    let port = spec().port.unwrap();
    let read = async |port, journal| sleep(login(Admin, port), journal).await;
    let ask = async |who, sessions: &RecordedSessions| login(who, port).check_lost_read(sessions).await;
    lost_read::a_login_that_cant_see_the_read_doesnt_end_it(port, read, ask).await;
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture, and restarts it"]
async fn restarted_server_has_ended_a_cut_read() {
    use lost_read::Login::Limited;
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| login(Limited, port).check_lost_read(sessions).await;
    lost_read::a_restart_ends_a_read(spec().port.unwrap(), read, ask).await;
}
#[test]
fn every_setting_of_our_own_connection_is_read_as_the_server_had_it() {
    session_settings::a_value_that_our_connection_sets_is_read_as_the_server_had_it();
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_settings_read_names_no_value_of_our_own_session() {
    let limited = || login(lost_read::Login::Limited, spec().port.unwrap());
    let (role, _) = lost_read::Login::Limited.credentials();
    let database = spec().database.unwrap();
    session_settings::our_own_values_never_stand_for_those_of_the_server(connector(), limited, &role, &database).await;
}
