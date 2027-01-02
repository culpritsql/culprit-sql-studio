//! These tests run only inside dev/smoke-providers.py's owned loopback fixture.
use super::*;
use culprit_model::{SnapshotBaseFields, snapshot_options::SnapshotOptions};
use culprit_mysql_knowledge::reads::session::statement_limit;
use culprit_protocol::{
    connection::ConnectionSpec,
    lost_read::{RecordedSessions, SessionJournal},
};

#[path = "../../../../../../tests/support/lost_read.rs"]
mod lost_read;
mod recorded_changes;
mod server_lists;

fn connector() -> Arc<Connector> {
    connector_for(None)
}

fn connector_for(database: Option<String>) -> Arc<Connector> {
    Arc::new(Connector::new(&connection_spec(database)).unwrap())
}

fn connection_spec(database: Option<String>) -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        database,
        port: Some(std::env::var("CULPRIT_MYSQL_TEST_PORT").expect("use the owned MySQL fixture").parse().unwrap()),
        user: Some(std::env::var("CULPRIT_MYSQL_TEST_USER").unwrap_or("root".into())),
        password: Some(std::env::var("CULPRIT_MYSQL_TEST_PASSWORD").expect("use the owned MySQL fixture").into()),
        ..Default::default()
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn owned_reads_share_bound_values_exact_counters_and_completed_setup_accounting() {
    let connector = connector();
    let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default(), Scope::Server);
    assert_eq!(reader.query_count(), 0);
    let rows = reader
        .read("SELECT CAST(? AS UNSIGNED) AS counter, CAST(NULL AS CHAR) AS unknown", vec![Value::UInt(u64::MAX)], 2)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].unsigned("counter").unwrap(), Some(u64::MAX));
    assert_eq!(rows[0].native_text("unknown").unwrap(), None);
    let again = reader.read("SELECT 42 AS answer", vec![], 1).await.unwrap();
    assert_eq!(again[0].unsigned("answer").unwrap(), Some(42));
    let metrics = reader.read_metrics().unwrap();
    assert!(metrics.is_valid());
    assert!(!metrics.has_unconfirmed_work());
    assert!(reader.query_count() >= 8);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_native_reader_retires_under_backpressure_without_waiting_for_the_consumer() {
    let connector = connector();
    let mut reader = ReadSession::new(
        connector.clone(),
        CollectionBudget { page_rows: 1, statement_timeout_ms: 200, ..Default::default() },
        Scope::Server,
    );
    reader.begin_stream("WITH RECURSIVE n AS (SELECT 1 AS value UNION ALL SELECT value+1 FROM n WHERE value<100) SELECT value FROM n",
        vec![], 101).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !reader.active.as_ref().unwrap().is_finished() {
        assert!(tokio::time::Instant::now() < deadline, "the native owner remained blocked on page delivery");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reader.streaming.is_some(), "the consumer must still own its receiver");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_native_timeout_discards_the_interrupted_client_and_preserves_known_shutdown() {
    let connector = connector();
    let (_, metrics) = super::native_acceptance::timeout(connector.clone()).await;
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());

    // A new owner may continue only after the interrupted request and its source have confirmed shutdown.
    let mut continued = ReadSession::new(connector.clone(), CollectionBudget::default(), Scope::Server);
    let next = continued.read("SELECT 42 AS answer", vec![], 1).await;
    let shutdown = continued.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(next.unwrap()[0].unsigned("answer").unwrap(), Some(42));
    assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_client_parameter_mismatch_dispatches_no_execution_and_keeps_the_protocol_synchronized() {
    let connector = connector();
    let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default(), Scope::Server);
    assert!(reader.read("SELECT ? AS answer", vec![], 1).await.is_err());
    assert_eq!(reader.read("SELECT 42 AS answer", vec![], 1).await.unwrap()[0].unsigned("answer").unwrap(), Some(42));
    assert!(!reader.read_metrics().unwrap().has_unconfirmed_work());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn catalog_resolves_the_selected_schema_and_measures_only_its_table_and_partition_indexes() {
    let database = catalog_schema();
    let mut socket = connector().connect(Scope::Server).await.unwrap();
    let mut connection = Borrowed(&mut socket);
    let mode = table_name_mode(&mut connection).await;
    let requests = if mode == 0 { database.clone() } else { database.to_ascii_uppercase() };
    let spec = connection_spec(Some(requests));
    let route = Connector::new(&spec).unwrap();
    let probe = crate::probe::probe(&mut connection, route.target()).await.unwrap();
    let catalog_name = if mode == 1 { database.to_ascii_lowercase() } else { database.clone() };
    let physical_schema = if mode == 0 { database } else { database.to_ascii_lowercase() };
    assert_eq!(probe.database, catalog_name);
    let native = crate::native::metadata::connection_context(&mut connection, route.target()).await.unwrap();
    assert_eq!(native.database_name, probe.database);

    let snapshot = catalog_scan(&spec).await;
    assert_eq!(snapshot.server.database, probe.database);
    let case_table = if mode == 1 { "casecatalog" } else { "CaseCatalog" };
    let plain = snapshot.tables.iter().find(|table| table.name == case_table).unwrap();
    assert!(plain.has_primary_key);
    if mode == 0 {
        assert!(!snapshot.tables.iter().find(|table| table.name == "casecatalog").unwrap().has_primary_key);
    } else {
        assert_eq!(snapshot.tables.iter().filter(|table| table.name.eq_ignore_ascii_case("CaseCatalog")).count(), 1);
    }
    let physical_table = if mode == 0 { "CaseCatalog" } else { "casecatalog" };
    let analyzed = culprit_mysql_knowledge::reads::session::query_with(
        &mut connection,
        "SELECT DATE_FORMAT(last_update, '%Y-%m-%dT%H:%i:%sZ') AS analyzed
           FROM mysql.innodb_table_stats WHERE database_name=CAST(? AS BINARY) AND table_name=CAST(? AS BINARY)",
        vec![Value::from(physical_schema.as_str()), Value::from(physical_table)],
    )
    .await
    .unwrap();
    let [analyzed] = analyzed.as_slice() else { panic!("exact schema and table for the native analysis clock") };
    let expected_analyzed = analyzed.native_text("analyzed").unwrap().unwrap();
    assert_eq!(plain.last_analyze.as_deref(), Some(expected_analyzed.as_str()));

    let lowercase_partitions =
        probe.flavor == crate::connect::Flavor::Mysql && culprit_model::version_at_least(&probe.version, [8, 0, 19]);
    let physical_parent = if mode == 0 { "PartCatalog" } else { "partcatalog" };
    let logical_parent = if mode == 1 { "partcatalog" } else { "PartCatalog" };
    let suffixes = if lowercase_partitions {
        ["#p#east#sp#hot-part", "#p#east#sp#cold#part", "#p#west#sp#north", "#p#west#sp#south"]
    } else {
        ["#P#EaSt#SP#Hot-Part", "#P#EaSt#SP#Cold#Part", "#P#WeSt#SP#North", "#P#WeSt#SP#South"]
    };
    for index in ["PRIMARY", "score_key"] {
        let mut native_bytes = 0;
        for suffix in suffixes {
            let key = format!("{physical_parent}{suffix}");
            native_bytes += exact_index_bytes(&mut connection, &physical_schema, &key, index).await;
        }
        let measured = snapshot.indexes.iter().find(|row| row.table == logical_parent && row.name == index).unwrap();
        assert_eq!(measured.size_bytes, Some(native_bytes as f64), "{index}");
        assert_eq!(measured.is_clustered, index == "PRIMARY");
    }
    for name in ["aux", "café"] {
        let bytes = exact_index_bytes(&mut connection, &physical_schema, name, "PRIMARY").await;
        let native = snapshot.indexes.iter().find(|index| index.table == name && index.is_primary_key).unwrap();
        assert_eq!(native.size_bytes, Some(bytes as f64), "{name}");
    }
    if mode == 0 {
        let opposite =
            if lowercase_partitions { "PartCatalog#P#east#SP#hot-part" } else { "PartCatalog#p#EaSt#sp#Hot-Part" };
        let bytes = exact_index_bytes(&mut connection, &physical_schema, opposite, "PRIMARY").await;
        let plain = snapshot.indexes.iter().find(|index| index.table == opposite && index.name == "PRIMARY").unwrap();
        assert_eq!(plain.size_bytes, Some(bytes as f64));
        assert!(plain.is_clustered);
    }
}

fn catalog_schema() -> String {
    std::env::var("CULPRIT_MYSQL_CATALOG_DATABASE").expect("seed dev/mysql/catalog-native.sql in the owned database")
}

async fn table_name_mode(connection: &mut impl QueryRead) -> u64 {
    culprit_mysql_knowledge::reads::session::query_one(connection, "SELECT @@lower_case_table_names AS mode")
        .await
        .unwrap()
        .unwrap()
        .unsigned("mode")
        .unwrap()
        .unwrap()
}

async fn catalog_scan(spec: &ConnectionSpec) -> SnapshotBaseFields {
    let provider = crate::MysqlProvider::new(spec).unwrap();
    provider
        .acquire("native-catalog", &SnapshotOptions { plans: 0, ..Default::default() }, |_, _| {
            unreachable!("this catalog fixture does not select native failures")
        })
        .await
        .unwrap()
        .into_parts()
        .0
        .into_fields()
}

async fn exact_index_bytes(connection: &mut impl QueryRead, schema: &str, key: &str, index: &str) -> u64 {
    let rows = culprit_mysql_knowledge::reads::session::query_with(
        connection,
        "SELECT stat_value AS pages, @@innodb_page_size AS page_size FROM mysql.innodb_index_stats
          WHERE database_name=CAST(? AS BINARY) AND table_name=CAST(? AS BINARY)
            AND index_name=CAST(? AS BINARY) AND stat_name='size'",
        vec![Value::from(schema), Value::from(key), Value::from(index)],
    )
    .await
    .unwrap();
    let [row] = rows.as_slice() else { panic!("expected exactly one native size row for {schema}.{key} {index}") };
    let bytes = row.unsigned("pages").unwrap().unwrap() * row.unsigned("page_size").unwrap().unwrap();
    assert!(bytes > 0);
    bytes
}

enum CatalogFault {
    Topology(culprit_model::Error),
    Dictionary(culprit_model::Error),
    IncompleteDictionary,
}

struct CatalogReadWithFault<'a> {
    native: ReadSession,
    fault: CatalogFault,
    attempted: &'a mut bool,
}

impl QueryRead for CatalogReadWithFault<'_> {
    fn connection_generation(&self) -> Option<u64> {
        self.native.connection_generation()
    }

    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        if sql.contains(" AS native_table")
            && sql.contains("information_schema.PARTITIONS")
            && let CatalogFault::Topology(error) = &self.fault
        {
            *self.attempted = true;
            return Err(error.clone());
        }
        if sql.contains(" AS dictionary_name") {
            match &self.fault {
                CatalogFault::Topology(_) => {}
                CatalogFault::Dictionary(error) => {
                    *self.attempted = true;
                    return Err(error.clone());
                }
                CatalogFault::IncompleteDictionary => {
                    *self.attempted = true;
                    let mut rows = self.native.read(sql, parameters, row_limit).await?;
                    let original = rows.len();
                    rows.retain(|row| !row.string("dictionary_name").to_ascii_lowercase().ends_with("#north"));
                    assert_eq!(rows.len() + 1, original);
                    return Ok(rows);
                }
            }
        }
        self.native.read(sql, parameters, row_limit).await
    }

    async fn explain(&mut self, sql: &str) -> Result<Option<Rec>> {
        self.native.explain(sql).await
    }

    fn queries_left(&self) -> u32 {
        self.native.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.native.until_innodb_looks_again().await
    }
}

#[async_trait::async_trait]
impl SettledSession for CatalogReadWithFault<'_> {
    fn generation(&self) -> Option<u64> {
        self.native.generation()
    }
    async fn settle_session(&mut self) -> SourceShutdown {
        self.native.settle_session().await
    }
}

#[async_trait::async_trait]
impl OwnedRead for CatalogReadWithFault<'_> {
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }

    fn read_metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        self.native.read_metrics()
    }

    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.native.stopped_read()
    }

    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn catalog_scan_keeps_definitions_and_usage_when_topology_is_denied_or_bounded() {
    let spec = connection_spec(Some(catalog_schema()));
    let good = catalog_scan(&spec).await;
    let route = Arc::new(Connector::new(&spec).unwrap());
    let mut socket = route.connect(Scope::Server).await.unwrap();
    let mut control = Borrowed(&mut socket);
    let probe = crate::probe::probe(&mut control, route.target()).await.unwrap();
    let mode = table_name_mode(&mut control).await;
    let primaries = good
        .indexes
        .iter()
        .filter(|index| {
            index.is_primary_key && matches!(index.table.to_ascii_lowercase().as_str(), "casecatalog" | "partcatalog")
        })
        .collect::<Vec<_>>();
    assert_eq!(primaries.len(), 2);
    assert!(primaries.iter().all(|index| index.is_clustered && index.size_bytes.is_some()));
    if mode == 0 && probe.performance_schema {
        assert!(primaries.iter().all(|index| index.reads.is_some() && index.writes.is_some()));
    }
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    for error in [
        CollectionStop::RowLimit.error(),
        culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "fixture topology denied"),
    ] {
        let mut attempted = false;
        let reader = CatalogReadWithFault {
            native: ReadSession::application(route.clone(), Scope::Server),
            fault: CatalogFault::Topology(error),
            attempted: &mut attempted,
        };
        let limited = crate::collect::acquire_with_reader(&route, spec.environment, "native-catalog", &options, reader)
            .await
            .unwrap()
            .into_parts()
            .0
            .into_fields();
        assert!(attempted);
        assert!(limited.sources.iter().any(|source| source.source == crate::sources::INDEXES.name
            && source.state == culprit_model::SourceState::Collected));
        for original in &primaries {
            let retained = limited
                .indexes
                .iter()
                .find(|index| index.table == original.table && index.name == original.name)
                .unwrap();
            assert!(retained.is_clustered);
            assert_eq!(retained.definition, original.definition);
            assert_eq!((retained.reads, retained.writes), (original.reads, original.writes));
            assert!(retained.size_bytes.is_none());
        }
        assert!(limited.tables.iter().all(|table| table.last_analyze.is_none()));
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn catalog_scan_withholds_only_unproven_statistics_when_dictionary_is_denied_or_incomplete() {
    let spec = connection_spec(Some(catalog_schema()));
    let good = catalog_scan(&spec).await;
    let route = Arc::new(Connector::new(&spec).unwrap());
    let primary = |name| {
        good.indexes.iter().find(|index| index.is_primary_key && index.table.eq_ignore_ascii_case(name)).unwrap()
    };
    let (ordinary, partitioned) = (primary("CaseCatalog"), primary("PartCatalog"));
    let table = good.tables.iter().find(|table| table.name == ordinary.table).unwrap();
    assert!(table.last_analyze.is_some());
    assert!(ordinary.size_bytes.is_some() && partitioned.size_bytes.is_some());

    for fault in [
        CatalogFault::Dictionary(culprit_model::Error::new(
            culprit_model::ErrorCode::PermissionDenied,
            "fixture dictionary denied",
        )),
        CatalogFault::Dictionary(CollectionStop::RowLimit.error()),
        CatalogFault::IncompleteDictionary,
    ] {
        let mut attempted = false;
        let reader = CatalogReadWithFault {
            native: ReadSession::application(route.clone(), Scope::Server),
            fault,
            attempted: &mut attempted,
        };
        let options = SnapshotOptions { plans: 0, ..Default::default() };
        let limited = crate::collect::acquire_with_reader(&route, spec.environment, "native-catalog", &options, reader)
            .await
            .unwrap()
            .into_parts()
            .0
            .into_fields();
        assert!(attempted);
        assert!(limited.sources.iter().any(|source| source.source == crate::sources::INDEXES.name
            && source.state == culprit_model::SourceState::Collected));
        for original in [ordinary, partitioned] {
            let retained = limited
                .indexes
                .iter()
                .find(|index| index.table == original.table && index.name == original.name)
                .unwrap();
            assert!(retained.is_clustered);
            assert_eq!(retained.definition, original.definition);
            assert_eq!((retained.reads, retained.writes), (original.reads, original.writes));
            let size = if original.table == ordinary.table { ordinary.size_bytes } else { None };
            assert_eq!(retained.size_bytes, size);
        }
        assert_eq!(
            limited.tables.iter().find(|row| row.name == ordinary.table).unwrap().last_analyze,
            table.last_analyze,
        );
    }
}

fn login(login: lost_read::Login, port: u16) -> Connector {
    let (user, password) = login.credentials();
    let own =
        ConnectionSpec { user: Some(user), password: Some(password.into()), port: Some(port), ..connection_spec(None) };
    Connector::new(&own).unwrap()
}
async fn sleep(connector: Connector, journal: Arc<dyn SessionJournal>) -> SourceShutdown {
    connector.sessions.keep_in(journal);
    let budget = CollectionBudget { statement_timeout_ms: 30_000, ..Default::default() };
    let mut reader = ReadSession::new(Arc::new(connector), budget, Scope::Server);
    let sql = format!("SELECT SLEEP({})", lost_read::STATEMENT.as_secs());
    assert!(reader.read(&sql, vec![], 1).await.is_err());
    reader.close().await
}
async fn limited(sql: &str, port: u16, journal: Arc<dyn SessionJournal>) -> SourceShutdown {
    let connector = login(lost_read::Login::Limited, port);
    connector.sessions.keep_in(journal);
    // The server gets nine tenths of the time that the client waits.
    let waits = (lost_read::LIMIT.as_millis() as u32 * 10).div_ceil(9);
    let budget = CollectionBudget { statement_timeout_ms: waits, page_bytes: 8 << 20, ..Default::default() };
    assert_eq!(statement_limit(&budget), lost_read::LIMIT);
    let mut reader = ReadSession::new(Arc::new(connector), budget, Scope::Server);
    assert!(reader.read(sql, vec![], 100_000).await.is_err());
    reader.close().await
}
/// `max_execution_time` ends the first one, and `net_write_timeout` the second one.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn native_cut_reads_end_at_the_limit_that_the_server_confirmed() {
    let port = connection_spec(None).port.unwrap();
    let ask = async |sessions: &RecordedSessions| {
        let answer = crate::lost_read::check(&login(lost_read::Login::Limited, port), sessions).await;
        println!("{answer:?}: {}", what_runs().await);
        answer
    };
    let sleeps = async |port, journal| limited("SELECT SLEEP(600)", port, journal).await;
    let sends = async |port, journal| {
        // MySQL 5.7 makes no text of more than 4 MiB.
        let rows = "SELECT REPEAT('x',4000000) FROM information_schema.COLUMNS a,information_schema.COLUMNS b";
        let sql = format!("SELECT SLEEP({}) AS filler UNION ALL {rows}", lost_read::SILENT.as_secs());
        limited(&sql, port, journal).await
    };
    set_sending_limit(lost_read::SENDING).await;
    let limits = tokio::join!(
        lost_read::a_cut_read_ends_at_the_limit_that_its_server_confirmed(port, sleeps, ask),
        lost_read::a_cut_read_that_sends_ends_at_the_limit_for_sending(port, sends, ask),
    );
    assert_eq!(limits, (lost_read::SENDING, lost_read::SENDING));
    set_sending_limit(Duration::from_secs(60)).await;
}
/// What the server itself says, for whoever has to find out why a read didn't end. If MySQL can't set its timer for a
/// limit, the statement runs without one, and only a counter says so
/// (https://dev.mysql.com/doc/refman/8.4/en/server-status-variables.html#statvar_Max_execution_time_set_failed).
async fn what_runs() -> String {
    let admin = connector();
    let mut admin = admin.connect(Scope::Server).await.unwrap();
    let sessions = "SELECT CONCAT_WS(' ',ID,COMMAND,TIME,STATE,LEFT(INFO,60)) FROM information_schema.PROCESSLIST \
                    WHERE ID<>CONNECTION_ID() AND COMMAND<>'Daemon'";
    let sessions: Vec<String> = admin.query(sessions).await.unwrap();
    let limits: Vec<(String, String)> = admin.query("SHOW GLOBAL STATUS LIKE 'Max%time%'").await.unwrap();
    format!("{sessions:?} {limits:?}")
}
async fn set_sending_limit(limit: Duration) {
    let admin = connector();
    let mut admin = admin.connect(Scope::Server).await.unwrap();
    admin.query_drop(format!("SET GLOBAL net_write_timeout={}", limit.as_secs())).await.unwrap();
}
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn native_question_about_a_cut_read_is_answered_for_a_login_without_extra_rights() {
    use lost_read::Login::Limited;
    let port = connection_spec(None).port.unwrap();
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |sessions: &RecordedSessions| crate::lost_read::check(&login(Limited, port), sessions).await;
    lost_read::a_cut_read_runs_until_its_server_says_that_it_ended(port, read, ask).await;
}
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn native_question_about_the_read_of_another_login_stays_open() {
    use lost_read::Login::Admin;
    let port = connection_spec(None).port.unwrap();
    let read = async |port, journal| sleep(login(Admin, port), journal).await;
    let ask = async |who, sessions: &RecordedSessions| crate::lost_read::check(&login(who, port), sessions).await;
    lost_read::a_login_that_cant_see_the_read_doesnt_end_it(port, read, ask).await;
}
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture, and restarts it"]
async fn restarted_server_has_ended_a_cut_read() {
    use lost_read::Login::Limited;
    let read = async |port, journal| sleep(login(Limited, port), journal).await;
    let ask = async |port, sessions: &RecordedSessions| crate::lost_read::check(&login(Limited, port), sessions).await;
    let since = recorded_changes::set_for_the_next_start().await;
    let port = lost_read::a_restart_ends_a_read(connection_spec(None).port.unwrap(), read, ask).await;
    recorded_changes::what_a_restart_and_full_statistics_hide(port, &since).await;
}
