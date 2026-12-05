//! These tests run only inside dev/smoke-providers.py's owned loopback fixture.
use super::*;
use culprit_core::ConnectionSpec;

fn connector() -> Arc<Connector> {
    connector_for(None)
}

fn connector_for(database: Option<String>) -> Arc<Connector> {
    Arc::new(
        Connector::new(&ConnectionSpec {
            engine: Some(culprit_core::engine_ids::MYSQL),
            host: "127.0.0.1".into(),
            database,
            port: Some(std::env::var("CULPRIT_MYSQL_TEST_PORT").expect("use the owned MySQL fixture").parse().unwrap()),
            user: Some(std::env::var("CULPRIT_MYSQL_TEST_USER").unwrap_or("root".into())),
            password: Some(std::env::var("CULPRIT_MYSQL_TEST_PASSWORD").expect("use the owned MySQL fixture").into()),
            ..Default::default()
        })
        .unwrap(),
    )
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
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(reader.streaming.is_some(), "the consumer must still own its receiver");
    assert!(reader.active.as_ref().unwrap().is_finished(), "the native owner remained blocked on page delivery");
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
    let database = std::env::var("CULPRIT_SMOKE_DATABASE").expect("use the owned MySQL fixture");
    let mut connection = connector().connect(Scope::Server).await.unwrap();
    let mode = crate::rows::query_one(&mut connection, "SELECT @@lower_case_table_names AS mode")
        .await
        .unwrap()
        .unwrap()
        .unsigned("mode")
        .unwrap()
        .unwrap();
    let requested = if mode == 0 { database.clone() } else { database.to_uppercase() };
    let route = connector_for(Some(requested));
    let probe = crate::probe::probe(&mut connection, &route).await.unwrap();
    assert_eq!(probe.database, database);
    let native = crate::native::metadata::connection_context(&mut connection, &route).await.unwrap();
    assert_eq!(native.database_name, probe.database);

    let tables = crate::catalog::tables(&mut connection, &probe.database).await.unwrap();
    if mode == 0 {
        let has_key = |name| tables.iter().find(|table| table.name == name).unwrap().has_primary_key;
        assert!(has_key("CaseCatalog"));
        assert!(!has_key("casecatalog"));
    } else {
        let mut selected = tables.iter().filter(|table| table.name.eq_ignore_ascii_case("CaseCatalog"));
        assert!(selected.next().unwrap().has_primary_key);
        assert!(selected.next().is_none());
    }
    let partitions = crate::rows::query_with(
        &mut connection,
        "SELECT stat_value AS pages, @@innodb_page_size AS page_size FROM mysql.innodb_index_stats
         WHERE database_name=CAST(? AS BINARY) AND LOWER(table_name) IN ('part_catalog#p#east', 'part_catalog#p#west')
         AND index_name='PRIMARY' AND stat_name='size'",
        vec![Value::from(database)],
    )
    .await
    .unwrap();
    assert_eq!(partitions.len(), 2);
    let native_bytes: u64 = partitions
        .iter()
        .map(|row| row.unsigned("pages").unwrap().unwrap() * row.unsigned("page_size").unwrap().unwrap())
        .sum();
    assert!(native_bytes > 0);
    let (indexes, _) = crate::catalog::indexes(&mut connection, &probe.database, &probe).await.unwrap();
    let index = indexes.iter().find(|index| index.table == "part_catalog" && index.name == "PRIMARY").unwrap();
    assert_eq!(index.size_bytes, Some(native_bytes as f64));
}
