//! Opt-in YSQL wire execution test against `dev/yugabyte`'s disposable loopback database.
use crate::YugabyteProvider;
use culprit_model::{Result, interactive::ExplainMode};
use culprit_pgwire::rows::tagged;
use culprit_pgwire_host::{Connector, INTERACTIVE, NativeRead as _, QueryRead, ReadSession, query_one};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
    text_query::{ArrayParameter, NoticeRead, Row},
};
use culprit_yugabyte_knowledge::{
    docdb::{LongWaits, NodeId, Visibility, Window, long_waits_sql},
    family::{
        catalog::{DefinitionKind, DefinitionRead, DefinitionText, project_columns},
        settings::SettingsRead,
    },
    long_waits::{NotAsked, OtherNodes, Sampled, WaitedFor, YsqlStorageOperation, long_waits},
    probe::AshRequests,
};
use culprit_yugabyte_portable::ID;
use lost_read::Login::{self, Admin, Limited};
use std::time::Duration;

#[path = "../../../../../tests/support/lost_read.rs"]
mod lost_read;
#[path = "../../../../../tests/support/session_settings.rs"]
mod session_settings;

fn server() -> u16 {
    lost_read::environment("CULPRIT_YSQL_TEST_PORT").parse().unwrap()
}

fn login(login: Login, port: u16) -> Connector {
    login_to(login, port, "culprit_yugabyte")
}

fn login_to(login: Login, port: u16, database: &str) -> Connector {
    let (user, password) = login.credentials();
    let spec = ConnectionSpec {
        engine: Some(ID),
        host: "127.0.0.1".into(),
        port: Some(port),
        database: Some(database.into()),
        user: Some(user),
        password: Some(password.into()),
        options: [("sslmode".to_owned(), "disable".to_owned())].into(),
        ..Default::default()
    };
    crate::wire::connector(&spec, crate::DRIVER.owner()).unwrap()
}

fn local() -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(ID),
        host: "127.0.0.1".into(),
        port: Some(server()),
        database: Some("culprit_yugabyte".into()),
        user: Some("yugabyte".into()),
        environment: culprit_model::Environment::Local,
        options: [("sslmode".to_owned(), "disable".to_owned())].into(),
        ..Default::default()
    }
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
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_cut_reads_end_at_the_limit_that_the_server_confirmed() {
    let ask = async |sessions: &RecordedSessions| login(Limited, server()).check_lost_read(sessions).await;
    let sleeps = async |port, journal| limited(login(Limited, port), journal, "SELECT pg_sleep(600)").await;
    let sending = lost_read::a_cut_read_ends_at_the_limit_that_its_server_confirmed(server(), sleeps, ask).await;
    assert_eq!(sending, Duration::from_secs(60), "the server has no limit of its own");
    // This one sends to a client that no longer reads. The server's own limit for that holds, and nobody waits for a minute.
    let (role, _) = Limited.credentials();
    session_settings::limit_the_sending(login(Admin, server()), &role, Some(lost_read::SENDING)).await;
    let silent = lost_read::SILENT.as_secs();
    let sql = format!("SELECT pg_sleep({silent})::text UNION ALL SELECT repeat('x', 50000000)");
    let sends = async |port, journal| limited(login(Limited, port), journal, &sql).await;
    let sending = lost_read::a_cut_read_that_sends_ends_at_the_limit_for_sending(server(), sends, ask).await;
    assert_eq!(sending, lost_read::SENDING);
    session_settings::limit_the_sending(login(Admin, server()), &role, None).await;
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_session_goes_on_after_a_statement_that_the_server_ended_at_the_limit_that_it_was_given() {
    culprit_pgwire_host::read::native_acceptance::timeout_confirmed(&login(Admin, server())).await;
}

/// A database for a single test, whose tables would be in the lists of all others.
struct OwnDatabase(&'static str);

impl OwnDatabase {
    async fn with(name: &'static str, statements: &[&str]) -> Self {
        let database = Self(name);
        // A test that failed leaves it behind.
        database.close().await;
        change("culprit_yugabyte", &[&format!("CREATE DATABASE {name} WITH COLOCATION = true")]).await;
        change(name, statements).await;
        database
    }
    /// A session as a scan has it.
    fn scan(&self) -> ReadSession {
        crate::read::scan(login_to(Admin, server(), self.0))
    }
    async fn close(&self) {
        change("culprit_yugabyte", &[&format!("DROP DATABASE IF EXISTS {}", self.0)]).await;
    }
}

async fn change(database: &str, statements: &[&str]) {
    let session = login_to(Admin, server(), database).connect_observed(culprit_pgwire_host::COLLECTOR).await.unwrap();
    let as_a_person =
        ["SET default_transaction_read_only = off", "SET statement_timeout = '3min'", "SET search_path = public"];
    for sql in as_a_person.iter().chain(statements) {
        let own = tagged(sql);
        let sends = async || session.fixture_client().batch_execute(&own).await;
        let mut sent = sends().await;
        // Another session changed the catalog at the same moment, or one that has just ended still counts as a user of
        // the database. The server has done nothing.
        for _ in 0..40 {
            let is_early = |error| matches!(culprit_pgwire_host::sql_state(error), Some("40001" | "55006"));
            if !sent.as_ref().is_err_and(is_early) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            sent = sends().await;
        }
        sent.unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    }
}

/// A session takes 10,000 rows, and this database has more columns. The report needs those of its large tables, of the one
/// that statements name instead of its partitions, and of a table that is too new to have a size.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_columns_that_do_not_fit_are_those_of_small_old_tables() {
    let database = OwnDatabase::with(
        "culprit_many_columns",
        &[
            "DO $$BEGIN FOR n IN 1..11 LOOP EXECUTE 'CREATE TABLE small_'||n||' ('||
                (SELECT string_agg('c'||c||' int',',') FROM generate_series(1,1000) c)||')'; COMMIT; END LOOP; END$$",
            "CREATE TABLE large AS SELECT n AS id, repeat('x', 100) AS note FROM generate_series(1,5000) n",
            "ANALYZE large",
            "CREATE TABLE in_parts (id int, note text) PARTITION BY RANGE (id)",
            "CREATE TABLE newest (id int, note text)",
        ],
    )
    .await;
    let mut scan = database.scan();
    let session = &mut scan;
    let read = DefinitionRead::new(DefinitionKind::Columns, 150_002, DefinitionText::Observed)
        .acquire(|sql, limit| async move { session.query(&sql, limit).await })
        .await
        .and_then(|rows| rows.read_as(project_columns));
    assert!(!matches!(scan.close().await, SourceShutdown::Unconfirmed));
    database.close().await;
    let (columns, more) = read.unwrap().into_parts();
    let of = |table: &str| columns.iter().filter(|column| column.table == table).count();
    assert!(more, "{} columns", columns.len());
    assert_eq!(["large", "in_parts", "newest"].map(of), [2; 3]);
    assert_eq!(of("small_1"), 0, "the oldest of the small ones");
    let small: Vec<_> = (1..=11).map(|n| of(&format!("small_{n}"))).collect();
    assert!(
        small.iter().all(|columns| [0, 1_000].contains(columns)),
        "a table has all of its columns or none: {small:?}"
    );
}

/// The report needs what is partitioned, large or too new to have a size, and each index whose build isn't done.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_lists_that_are_cut_keep_the_largest_tables_and_count_all() {
    use culprit_yugabyte_knowledge::catalog_scan::{
        ALL_ROWS, OriginalRelation, indexes_sql, properties_sql, sizes_sql, tables_sql,
    };
    let database = OwnDatabase::with(
        "culprit_cut_lists",
        &[
            "CREATE TABLE small_1 (id int PRIMARY KEY, note text)",
            "CREATE INDEX small_note ON small_1 (note)",
            "CREATE TABLE small_2 (id int)",
            "CREATE TABLE large (id int PRIMARY KEY, note text)",
            "INSERT INTO large SELECT n, 'note '||n FROM generate_series(1,5000) n",
            "CREATE INDEX large_note ON large (note)",
            "ANALYZE large",
            "CREATE TABLE in_parts (id int, note text) PARTITION BY RANGE (id)",
            "CREATE TABLE part_1 PARTITION OF in_parts FOR VALUES FROM (0) TO (10)",
            "CREATE INDEX parts_id ON ONLY in_parts (id)",
            "CREATE TABLE newest (id int)",
        ],
    )
    .await;
    let mut scan = database.scan();
    let mut wrong = vec![];
    for (list, sql, limit, kept, all) in [
        ("tables", tables_sql(3), 3, &["in_parts", "large", "newest"][..], 6),
        ("the collector's tables", OriginalRelation::Table.sql(3), 3, &["in_parts", "large", "newest"], 6),
        ("indexes", indexes_sql(3), 3, &["large_note", "large_pkey", "parts_id"], 5),
        ("the collector's indexes", OriginalRelation::Index.sql(3), 3, &["large_note", "large_pkey", "parts_id"], 5),
        ("the unfinished index", indexes_sql(1), 1, &["parts_id"], 5),
        ("properties", properties_sql(4), 4, &["in_parts", "large", "large_note", "parts_id"], 9),
        ("sizes", sizes_sql(2), 2, &["large", "large_note"], 7),
    ] {
        let rows = match scan.query(&sql, limit).await {
            Ok(rows) => rows,
            Err(error) => {
                wrong.push(format!("{list}: {error:?}"));
                break;
            }
        };
        let mut names: Vec<_> = rows.iter().map(|row| row.string("name")).collect();
        names.sort();
        let counts: Vec<_> = rows.iter().map(|row| row.string(ALL_ROWS)).collect();
        if names != kept || counts.iter().any(|count| *count != all.to_string()) {
            wrong.push(format!("{list}: {names:?} of {counts:?}"));
        }
    }
    assert!(!matches!(scan.close().await, SourceShutdown::Unconfirmed));
    database.close().await;
    assert_eq!(wrong, [""; 0]);
}

/// A session that changes the catalog of the server. When a statement fails after such a change, the server runs it again.
struct Catalog(culprit_pgwire::ObservedSession);

impl Catalog {
    async fn open() -> Self {
        let session = login(Admin, server()).connect_observed(culprit_pgwire_host::COLLECTOR).await.unwrap();
        let catalog = Self(session);
        // A test that failed leaves its table behind, and the next one has to show its own result.
        for sql in [
            "SET default_transaction_read_only = off",
            "DROP TABLE IF EXISTS public.changes",
            "CREATE TABLE public.changes(id int)",
        ] {
            catalog.run(sql).await;
        }
        catalog
    }
    async fn run(&self, sql: &str) {
        let own = tagged(sql);
        let sends = async || self.0.fixture_client().batch_execute(&own).await;
        let mut sent = sends().await;
        // Another session changed the catalog at the same moment. The server asks for a new try and has done nothing.
        for _ in 0..5 {
            if !matches!(&sent, Err(error) if culprit_pgwire_host::sql_state(error) == Some("40001")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            sent = sends().await;
        }
        sent.unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    }
    async fn count(&self, sql: &str) -> u64 {
        query_one(self.0.fixture_client(), sql).await.unwrap().unwrap().text("count").unwrap().parse().unwrap()
    }
    async fn change(&self) {
        const VERSION: &str = "SELECT sum(current_version) AS count FROM pg_catalog.pg_yb_catalog_version";
        let before = self.count(VERSION).await;
        self.run("ALTER TABLE public.changes ADD COLUMN more int").await;
        self.run("ALTER TABLE public.changes DROP COLUMN more").await;
        assert!(self.count(VERSION).await > before, "the catalog has to change, or the test shows nothing");
    }
    /// How many sessions run a statement with this text.
    async fn running(&self, text: &str) -> u64 {
        self.count(&format!(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity
             WHERE state = 'active' AND pid <> pg_catalog.pg_backend_pid() AND query LIKE '%{text}%'"
        ))
        .await
    }
    async fn until_running(&self, texts: &[&str]) {
        for text in texts {
            let runs = async {
                while self.running(text).await == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), runs).await.unwrap_or_else(|_| panic!("nobody runs {text}"));
        }
    }
    async fn close(self) {
        self.run("DROP TABLE public.changes").await;
    }
}

/// Without the statement in front, the server runs each of them again, with a whole new limit. Our own stop ends that second
/// run and with it the session.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_read_ends_at_its_limit_although_the_catalog_has_changed_meanwhile() {
    let (catalog, connector) = (Catalog::open().await, login(Admin, server()));
    let changes = async {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            catalog.change().await;
        }
    };
    tokio::select! {
        biased;
        _ = culprit_pgwire_host::read::native_acceptance::timeout_confirmed(&connector) => (),
        () = changes => unreachable!(),
    }
    catalog.close().await;
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_statement_in_front_of_a_read_has_our_mark_and_takes_none_of_its_time() {
    use culprit_model::workload::StatementOrigin;
    let budget = CollectionBudget { statement_timeout_ms: 2_000, ..Default::default() };
    let mut reader = ReadSession::new(login(Admin, server()), budget);
    let observer = Catalog(login(Admin, server()).connect_observed(INTERACTIVE).await.unwrap());
    reader.query("SELECT 1", 1).await.unwrap();
    let read = reader.query("SELECT pg_catalog.pg_sleep(1.5) AS fronted", 1);
    let shown = async {
        observer.until_running(&["fronted"]).await;
        let sql = "SELECT query FROM pg_catalog.pg_stat_activity
                   WHERE state = 'active' AND pid <> pg_catalog.pg_backend_pid() AND query LIKE '%fronted%'";
        query_one(observer.0.fixture_client(), sql).await.unwrap().unwrap().text("query").unwrap()
    };
    let (answer, shown) = tokio::join!(read, shown);
    assert_eq!(answer.unwrap().len(), 1);
    let origin = |text: &str| StatementOrigin::from_sql_for_grammar(text, crate::DRIVER.owner().grammar());
    let template = culprit_model::Digest::sha256(b"SELECT pg_catalog.pg_sleep(1.5) AS fronted");
    assert!(shown.starts_with("SET default_transaction_read_only = on"), "{shown}");
    assert_eq!(origin(&shown), (StatementOrigin::CulpritMonitoring, Some(template)), "{shown}");
    let setting = reader.query("SELECT pg_catalog.current_setting('default_transaction_read_only') AS own", 1).await;
    assert_eq!(setting.unwrap()[0].text("own").as_deref(), Some("on"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let ours = "FROM pg_stat_statements WHERE query LIKE 'SET default_transaction_read_only = on%__YB_STAT_PLANS_SKIP%'
                OR query LIKE '%AS fronted%culprit:monitor%'";
    let kept =
        culprit_pgwire_host::rows::checked_query(observer.0.fixture_client(), &format!("SELECT query {ours}"), 100)
            .await
            .unwrap();
    let kept: Vec<_> = kept.iter().map(|row| row.text("query").unwrap()).collect();
    println!("{kept:#?}");
    assert!(kept.iter().any(|text| text.starts_with("SET")) && kept.iter().any(|text| text.contains("fronted")));
    for text in &kept {
        assert!(origin(text).0.is_culprit(), "{text}");
        assert!(text.trim_end().ends_with(culprit_pgwire::rows::TAG), "a scan leaves it out by its end: {text}");
    }
}

/// It names a table at its start and asks for its size later. By then the table is gone.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_read_of_a_table_that_was_dropped_meanwhile_is_sent_once_more() {
    let catalog = Catalog::open().await;
    let sql = "SELECT pg_table_size(c.oid) AS early, pg_sleep(2), pg_table_size(c.oid) AS late
               FROM pg_class c WHERE c.relname = 'dropped_meanwhile'";
    let limited = || ReadSession::new(login(Admin, server()), CollectionBudget::default());
    for (mut reader, asked) in [(limited(), 2), (limited().continuing_after_a_stop(), 3)] {
        catalog.run("CREATE TABLE public.dropped_meanwhile(id int)").await;
        reader.query("SELECT 1", 1).await.unwrap();
        let drops = async {
            catalog.until_running(&["dropped_meanwhile"]).await;
            catalog.run("DROP TABLE public.dropped_meanwhile").await;
        };
        let (answer, ()) = tokio::join!(reader.query_with_state(sql, 10), drops);
        let answer = answer.map(|rows| rows.len()).map_err(|failure| {
            println!("{:?}", failure.error);
            (failure.sql_state.map(|state| state.code().to_owned()), failure.error.message.to_string())
        });
        println!("{answer:?}");
        assert_eq!(culprit_protocol::text_query::MeteredQuery::queries(&reader), asked + 1, "{answer:?}");
        match asked {
            2 => assert_eq!(
                answer.unwrap_err(),
                (Some("XX000".into()), "Database operation failed: Other failure (code XX000)".into())
            ),
            _ => assert_eq!(answer.unwrap(), 0, "the table is gone"),
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    catalog.close().await;
}

/// How a statement of a person ended.
struct Told {
    stop: Option<culprit_protocol::CollectionStop>,
    words: String,
    took: Duration,
    rows: u64,
}

fn shown_error(error: &culprit_model::Error) -> String {
    [Some(&error.message), error.hint.as_ref()].into_iter().flatten().cloned().collect::<Vec<_>>().join(" ")
}

/// Nothing goes in front of the statement of a person. A read of theirs runs in a block, where the server repeats nothing. It
/// can run a change again that has failed, and what we say has to be true then, too.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_statement_of_a_person_is_told_as_it_ended_although_the_server_can_run_it_again() {
    use culprit_protocol::CollectionStop;
    use std::time::Instant;
    let (catalog, provider) = (Catalog::open().await, YugabyteProvider::new(&local()).unwrap());
    catalog.run("CREATE TABLE public.written(name text)").await;
    // Only the first run of such a change sleeps for a minute. A sequence keeps its number when that run is rolled back.
    let change = |name: &str, again: u32| {
        format!(
            "INSERT INTO public.written SELECT 'person_{name}'
             WHERE pg_sleep(CASE WHEN nextval('public.runs_{name}') = 1 THEN 60 ELSE {again} END)::text = ''"
        )
    };
    let changes = [("stopped", 60), ("ends_quickly", 0), ("late", 60)];
    for (name, _) in changes {
        catalog.run(&format!("CREATE SEQUENCE public.runs_{name}")).await;
    }
    let (changed, _) = tokio::sync::broadcast::channel::<()>(1);
    let is_changed = || {
        let mut changed = changed.subscribe();
        async move { changed.recv().await.unwrap() }
    };
    // A read of a person goes through a cursor, and then the server shows only that.
    let shown = |name: &str| if name == "read" { "FETCH FORWARD".into() } else { format!("person_{name}") };
    let catalog = &catalog;
    let provider = &provider;
    let told = |name: &'static str, sql: String, stop: bool| {
        let changed = is_changed();
        async move {
            let started = Instant::now();
            let asked = async {
                match stop {
                    true => changed.await,
                    false => std::future::pending().await,
                }
            };
            let answer = culprit_read::stoppable(asked, async {
                if name == "read" { provider.preview(&sql, 1).await } else { provider.execute(&sql, 1).await }
            })
            .await
            .unwrap();
            let took = started.elapsed();
            // Nothing of it may go on when we say how it ended.
            let runs = catalog.running(&shown(name)).await;
            let rows =
                catalog.count(&format!("SELECT count(*) FROM public.written WHERE name = 'person_{name}'")).await;
            let words = match &answer {
                Ok(result) => format!("{:?}", result.messages),
                Err(error) => shown_error(error),
            };
            println!("{name}: after {took:?}, with {rows} rows written, the person reads: {words}");
            assert_eq!(runs, 0, "{name}");
            Told { stop: answer.err().map(|error| CollectionStop::from_error(&error)), words, took, rows }
        }
    };
    let sql = |index: usize| change(changes[index].0, changes[index].1);
    let read = "SELECT pg_sleep(60)".to_owned();
    let alters = async {
        let all = ["stopped", "ends_quickly", "late", "read"].map(shown);
        catalog.until_running(&all.each_ref().map(String::as_str)).await;
        catalog.change().await;
        changed.send(()).unwrap();
    };
    let (stopped, quick, late, read, ()) = tokio::join!(
        told("stopped", sql(0), true),
        told("ends_quickly", sql(1), true),
        told("late", sql(2), false),
        told("read", read, false),
        alters,
    );
    let (limit, preview) = (culprit_model::limits::QUERY_TIMEOUT, culprit_model::limits::PREVIEW_TIMEOUT);
    // The answer "cancelled" can come after the storage has written a row, so nothing is said to be proven.
    let check = "The change may have been made, all of it or a part. Check that before you run it again.";
    let by_the_person = format!("The statement was stopped before it had finished. {check}");
    let by_us = format!("The statement was still running after 30.0 s, so Culprit stopped it. {check}");
    // The server itself ends the read at its limit, and a request to stop looks the same there.
    let by_the_server = "The statement was still running after 5.0 s, so the server stopped it (code 57014). \
                         Use a more selective query, or try again."
        .to_owned();
    // Our own stop comes one second after the server's limit, also when the server is in the second run by then.
    for (told, stop, words, longest) in [
        (&stopped, CollectionStop::Cancelled, by_the_person, Duration::from_secs(15)),
        (&late, CollectionStop::TimedOut, by_us, limit + Duration::from_secs(5)),
        (&read, CollectionStop::TimedOut, by_the_server, preview + Duration::from_secs(3)),
    ] {
        assert_eq!((told.stop, told.rows, &told.words), (Some(stop), 0, &words));
        assert!(told.took < longest, "{stop:?} after {:?}", told.took);
    }
    assert!(late.took >= limit && read.took >= preview, "something else ended them");
    // The request to stop ended its first run, and the second one was done before the next request. Then the person reads that
    // it's committed.
    let committed = culprit_model::t!("provider.pgwire.result.committed").to_string();
    let is_told = (quick.stop.is_none(), quick.words.contains(&committed));
    assert_eq!(is_told, (quick.rows == 1, quick.rows == 1), "{} with {} rows", quick.words, quick.rows);
    for (name, _) in changes {
        catalog.run(&format!("DROP SEQUENCE public.runs_{name}")).await;
    }
    catalog.run("DROP TABLE public.written").await;
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_question_about_a_cut_read_is_answered_for_a_login_without_extra_rights() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |sessions: &RecordedSessions| login(Limited, server()).check_lost_read(sessions).await;
    lost_read::a_cut_read_runs_until_its_server_says_that_it_ended(server(), read, ask).await;
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_question_about_the_read_of_another_login_stays_open() {
    let read = async |port, journal| sleep(login(Admin, port), journal).await;
    let ask = async |who, sessions: &RecordedSessions| login(who, server()).check_lost_read(sessions).await;
    lost_read::a_login_that_cant_see_the_read_doesnt_end_it(server(), read, ask).await;
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT, and restarts the server"]
async fn restarted_server_has_ended_a_cut_read() {
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| login(Limited, port).check_lost_read(sessions).await;
    lost_read::a_restart_ends_a_read(server(), read, ask).await;
}

/// Recorded on a healthy server of 2026.1.2.0: `FOR i IN .. LOOP UPDATE .. SET changes = 5 WHERE id = ..; COMMIT; END LOOP`.
/// One letter for what its session did in each second: it works, it commits, or it waits for the row to change. From the
/// first of these waits to the last one it's 49 seconds.
const A_LOOP: &str = "CACCACCWACACAAAWCCCAAWWCCWWCAWCCWWAWCCAWCWCWAACAAWAWACAAWCCC";

/// The server looks for the long waits in samples that were recorded, so no test has to wait for them.
async fn long_waits_in(sessions: &[(&str, &str)]) -> Vec<(YsqlStorageOperation, WaitedFor)> {
    const SAMPLES: &str = "pg_catalog.yb_active_session_history(to_timestamp((($1::text[])[1])::float8),\
                           to_timestamp((($1::text[])[2])::float8))";
    let (begin, minutes) = (1_800_000_000.0, 5.0);
    let window = Window::from_epoch_seconds(begin, begin + minutes * 60.0).unwrap();
    let node = NodeId::parse(&"b".repeat(32)).unwrap();
    let whose = LongWaits::OfThisNode(Some(&node));
    let (sql, params) =
        long_waits_sql(&whose, Visibility::AllStatistics, 1, &window, AshRequests::WithSession, 10).unwrap();
    let seconds: Vec<_> = sessions
        .iter()
        .map(|(request, seconds)| {
            assert!(seconds.bytes().all(|second| b"ACW".contains(&second)));
            format!(
                "SELECT to_timestamp({begin}+second) AS sample_time,'{request}'::uuid AS root_request_id,
                (-42)::bigint AS query_id,'{}'::uuid AS top_level_node_id,4711 AS pid,0::bigint AS rpc_request_id,
                'YSQL'::text AS wait_event_component,1::oid AS ysql_dbid,CASE substr('{seconds}',second,1)
                    WHEN 'W' THEN 'TableWrite' WHEN 'C' THEN 'TransactionCommit' ELSE 'OnCpu_Active' END AS wait_event
                FROM generate_series(1,{}) AS second",
                node.as_str(),
                seconds.len()
            )
        })
        .collect();
    let recorded = sql.replace(SAMPLES, &format!("({}) AS recorded", seconds.join(" UNION ALL ")));
    assert_ne!(sql, recorded, "the statement reads the history of the server");
    let mut reader = ReadSession::new(login(Admin, server()), CollectionBudget::default());
    let rows = reader.query_array_rows(&recorded, ArrayParameter::Text(params), 11).await.unwrap();
    let here = rows.iter().map(Sampled::decode).collect::<Result<Vec<_>>>().unwrap();
    assert!(!matches!(reader.close().await, SourceShutdown::Unconfirmed));
    let waits = long_waits(&node, 1, here, OtherNodes::not_asked(NotAsked::NotAllowed));
    waits.into_iter().map(|wait| (wait.operation.unwrap(), wait.waited_for)).collect()
}

/// A list of waits keeps those that began first, and says how many there are. Other tests can wait here too.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_list_of_lock_waits_keeps_the_first_ones_and_counts_all() {
    let session = async || login(Admin, server()).connect_observed(culprit_pgwire_host::COLLECTOR).await.unwrap();
    let run = async |session: &culprit_pgwire::ObservedSession, sql: &str| {
        session.fixture_client().batch_execute(&tagged(sql)).await.unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    };
    let holder = session().await;
    for sql in [
        "SET default_transaction_read_only = off",
        "DROP TABLE IF EXISTS public.queue",
        "CREATE TABLE public.queue(id int PRIMARY KEY, changes int)",
        "INSERT INTO public.queue VALUES (1,0),(2,0)",
        "BEGIN",
        "UPDATE public.queue SET changes = 1",
    ] {
        run(&holder, sql).await;
    }
    let mut waiting = Vec::new();
    for id in [2, 1] {
        let waiter = session().await;
        run(&waiter, "SET default_transaction_read_only = off").await;
        // The server names neither the node nor the transaction if the change is a transaction by itself.
        run(&waiter, "BEGIN").await;
        let sql = tagged(&format!("UPDATE public.queue SET changes = 2 WHERE id = {id}; ROLLBACK"));
        waiting.push(tokio::spawn(async move { waiter.fixture_client().batch_execute(&sql).await }));
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    let mut reader = ReadSession::new(login(Admin, server()), CollectionBudget::default());
    let database = "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()";
    let database = reader.query(database, 1).await.unwrap()[0].text("oid").unwrap().parse().unwrap();
    reader.query("SET yb_locks_min_txn_age=0", 1).await.unwrap();
    let mut list = async |limit| {
        let (sql, values) = culprit_yugabyte_knowledge::activity::lock_query(database, None, limit).unwrap();
        reader.query_array_rows(&sql, ArrayParameter::Text(values), limit).await.unwrap()
    };
    let mut seen = Err(String::new());
    for _ in 0..20 {
        let (all, first) = (list(1_000).await, list(1).await);
        // The server doesn't always say which session it is. One began to wait two seconds after the other. The rows of one
        // transaction are measured one after the other, so they differ by a little.
        let waits: Vec<_> = all.iter().filter_map(|row| row.text("wait_ms")?.parse::<u64>().ok()).collect();
        let is_sorted = waits.is_sorted_by(|one, next| one + 100 > *next) && waits.len() == all.len();
        let are_two = waits.first().zip(waits.last()).is_some_and(|(longest, shortest)| *longest > shortest + 1_000);
        let is_first = first.len() == 1 && first[0].text("transaction") == all[0].text("transaction");
        let counted = first.iter().all(|row| row.text("all_rows") == Some(all.len().to_string()));
        if is_first && counted && is_sorted && are_two {
            seen = Ok(());
            break;
        }
        seen = Err(format!("they have waited for {waits:?} ms, and the list with one place has {first:?} of {all:?}"));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    run(&holder, "ROLLBACK").await;
    for waiter in waiting {
        waiter.await.unwrap().unwrap();
    }
    run(&holder, "DROP TABLE public.queue").await;
    assert!(!matches!(reader.close().await, SourceShutdown::Unconfirmed));
    seen.unwrap();
}

/// The loop changes one row after the other, and each of them quickly. A single change that waits as long is a long wait, and
/// the report says that nobody knows why.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_quick_changes_one_after_the_other_are_no_long_wait_and_a_single_slow_one_is() {
    let [quick, slow] = ["00000001-1111-2222-3333-444444444444", "00000002-1111-2222-3333-444444444444"];
    assert_eq!(long_waits_in(&[(quick, A_LOOP)]).await, []);
    let held = format!("A{}C", "W".repeat(76));
    let unknown = |waited_ms| {
        let why = WaitedFor::Unknown { why: NotAsked::NotAllowed, waited_ms, slow_node: None };
        (YsqlStorageOperation::Write, why)
    };
    assert_eq!(long_waits_in(&[(quick, A_LOOP), (slow, &held)]).await, [unknown(75_000)]);
    // A loop in which one of the rows was held for a while. Only that time counts, also after the loop goes on.
    let stops_once = format!("{A_LOOP}A{}A{A_LOOP}", "W".repeat(34));
    assert_eq!(long_waits_in(&[(slow, &stops_once)]).await, [unknown(33_000)]);
}

/// The session of a real scan. Instead of one statement it sleeps, longer than a statement may run. The server
/// has the limit of a scan by then. This connection gets a shorter one, and it ends with the statement.
struct StopsOnce {
    session: ReadSession,
    instead_of: String,
    connections: Vec<Option<u64>>,
}

#[async_trait::async_trait]
impl QueryRead for StopsOnce {
    fn connection_generation(&self) -> Option<u64> {
        self.session.connection_generation()
    }
    fn connection_ended(&self) -> bool {
        self.session.connection_ended()
    }
    async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
        let stops = sql == self.instead_of;
        if stops {
            let own = self.session.query("SELECT current_setting('statement_timeout') AS own_limit", 1).await?;
            let own_limit = format!("{}s", culprit_model::limits::OBSERVE_TIMEOUT.as_secs());
            assert_eq!(
                own[0].text("own_limit").as_deref(),
                Some(own_limit.as_str()),
                "the server has the limit of a scan"
            );
            self.session.query("SELECT set_config('statement_timeout','1s',false)", 1).await?;
        }
        let answer = self.session.query(if stops { "SELECT pg_sleep(60)" } else { sql }, row_limit).await;
        self.connections.push(self.session.connection_generation());
        answer
    }
    async fn query_array_rows(&mut self, sql: &str, values: ArrayParameter, row_limit: usize) -> Result<Vec<Row>> {
        self.session.query_array_rows(sql, values, row_limit).await
    }
}

#[async_trait::async_trait]
impl NoticeRead for StopsOnce {
    fn notices(&self) -> u64 {
        self.session.notices()
    }
    async fn before_deadline(&mut self) {
        self.session.before_deadline().await;
    }
}

/// The real server ends the read of the indexes. The scan logs in again, finds the same node and reads everything else.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_scan_goes_on_over_another_connection_after_a_read_that_was_stopped() {
    use culprit_model::{SourceState, coverage::sources, snapshot_options::SnapshotOptions};
    let provider = YugabyteProvider::new(&local()).unwrap();
    let mut session = StopsOnce {
        session: crate::read::scan(provider.connector.clone()),
        instead_of: culprit_yugabyte_knowledge::catalog_scan::indexes_sql(culprit_model::limits::MAX_RESULT_ROWS),
        connections: vec![],
    };
    let scan = culprit_yugabyte_knowledge::reads::observe(
        &provider,
        "one read stops",
        &SnapshotOptions::default(),
        &mut session,
    )
    .await;
    let StopsOnce { session, connections, .. } = session;
    let scan = session.finish(scan).await.unwrap();
    let mut used = connections.iter().flatten().collect::<Vec<_>>();
    used.dedup();
    assert_eq!(used.len(), 2, "one login for the scan and one after the stop: {connections:?}");
    let fields = scan.base().fields();
    let read = |source: &str| {
        let outcome = fields.sources.iter().find(|outcome| outcome.source.as_str() == source).unwrap();
        println!("{source}: {:?} {:?}", outcome.state, outcome.reason_text());
        outcome.state
    };
    assert_eq!(read(sources::INDEXES), SourceState::Unavailable);
    for source in [sources::TABLES, sources::COLUMNS, sources::SETTINGS, sources::WORKLOAD] {
        assert_ne!(read(source), SourceState::Unavailable, "{source}");
    }
    assert!(!fields.columns.is_empty() && fields.indexes.is_empty());
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_execution_retains_native_metrics_notices_and_transaction_boundaries() {
    let roster = crate::DRIVER.roster();
    let spec = local();
    let session = {
        let owner = roster.require(&ID).unwrap();
        crate::wire::connector(&spec, owner)
    }
    .unwrap()
    .connect_observed(INTERACTIVE)
    .await
    .unwrap();
    let before = session.notices();
    session
        .fixture_client()
        .batch_execute(&tagged("DO $$ BEGIN RAISE WARNING 'Culprit partial-source test'; END $$"))
        .await
        .unwrap();
    assert_eq!(session.notices() - before, 1, "server warnings must not disappear behind a successful response");

    let provider = YugabyteProvider::new(&spec).unwrap();
    session
        .fixture_client()
        .simple_query("SELECT name FROM public.customers WHERE id = 42 ORDER BY name /* ysql_native_test */")
        .await
        .unwrap();
    let recorded = query_one(
        session.fixture_client(),
        "SELECT queryid::text AS id FROM pg_stat_statements WHERE query LIKE '%ysql_native_test%'
         AND userid = (SELECT oid FROM pg_roles WHERE rolname = current_user) LIMIT 1",
    )
    .await
    .unwrap()
    .unwrap();
    let id = recorded.text("id").unwrap();
    let statement = culprit_protocol::RecordedStatement::new(
        "SELECT name FROM public.customers WHERE id = $1 ORDER BY name",
        &id,
        None,
    );
    let own = provider.recorded_local_text(statement).await.unwrap();
    assert!(own.contains("ysql_native_test"));
    assert_eq!(
        provider.explain_ysql(&own, ExplainMode::Estimated).await.unwrap().kind,
        culprit_model::plan::PlanKind::Generic
    );
    let rows = provider.run("SELECT n FROM generate_series(1, 20) n", 3).await.unwrap();
    assert_eq!(rows.rows.len(), 3);
    assert!(rows.truncated);
    assert!(
        provider.execute("SELECT 100 / (20 - n) FROM generate_series(1, 20) n", 3).await.is_err(),
        "a late error after the display budget is still an error"
    );
    let old = provider.run("SELECT total FROM public.orders WHERE id = 42", 1).await.unwrap();
    let measured = provider
        .explain_ysql("UPDATE public.orders SET total = total + 1 WHERE id = 42", ExplainMode::Analyze)
        .await
        .unwrap();
    assert_eq!(measured.kind, culprit_model::plan::PlanKind::Actual);
    assert_eq!(
        provider.run("SELECT total FROM public.orders WHERE id = 42", 1).await.unwrap().rows,
        old.rows,
        "measured writes must roll back"
    );
    let plan = provider
        .explain_ysql("SELECT * FROM public.orders WHERE customer_id = 42 LIMIT 10", ExplainMode::Analyze)
        .await
        .unwrap();
    assert!(
        plan.raw.as_deref().unwrap().contains("Storage Table Rows Scanned"),
        "measured YSQL plans need DocDB DIST metrics"
    );
    assert!(
        plan.nodes().iter().all(|n| n.table_rows.is_none()),
        "YSQL must not receive heap-based row-count enrichment"
    );
}

#[test]
fn every_setting_of_our_own_connection_is_read_as_the_server_had_it() {
    session_settings::a_value_that_our_connection_sets_is_read_as_the_server_had_it();
}

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_settings_read_names_no_value_of_our_own_session() {
    let limited = || login(Limited, server());
    let (role, _) = Limited.credentials();
    let admin = login(Admin, server());
    session_settings::our_own_values_never_stand_for_those_of_the_server(admin, limited, &role, "culprit_yugabyte")
        .await;
}
