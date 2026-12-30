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
use culprit_yugabyte_knowledge::family::settings::SettingsRead;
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
    let (user, password) = login.credentials();
    let spec = ConnectionSpec {
        engine: Some(ID),
        host: "127.0.0.1".into(),
        port: Some(port),
        database: Some("culprit_yugabyte".into()),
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
        instead_of: culprit_yugabyte_knowledge::catalog_scan::indexes_sql(),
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
