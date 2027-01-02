//! What a client prepared. MySQL 9.7 counts it among the statements, with a word in front, and the releases before it and
//! MariaDB count nothing of it. Culprit prepares its own reads with values too.
use super::*;
use culprit_model::snapshot_options::SnapshotOptions;
use mysql_async::prelude::Queryable;

const DATABASE: &str = "culprit_prepared";
/// These columns are no words of the servers, so each of them writes them alike.
const READ: &str = "SELECT `customer` FROM `orders` WHERE `order_no` = ?";
const WRITE: &str = "UPDATE `orders` SET `customer` = ? WHERE `order_no` = ?";
const TYPED: &str = "DELETE FROM `orders` WHERE `order_no` = ?";

/// The server's own schemas. Of all the sessions in this database, only Culprit's read them.
fn is_own(text: &str) -> bool {
    ["performance_schema", "information_schema"].iter().any(|schema| text.to_ascii_lowercase().contains(schema))
}

async fn scan(provider: &crate::MysqlProvider) -> Vec<culprit_model::workload::QueryStat> {
    let acquired = provider
        .acquire("prepared", &SnapshotOptions::default(), |_, _| unreachable!("no failures are asked for"))
        .await
        .unwrap();
    acquired.into_parts().0.into_fields().workload.unwrap().queries
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_that_a_client_prepared_counts_as_the_statement_it_is() {
    let mut admin = fixture().connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let counted = is_mysql_since(&version, [9, 7, 0]);
    let log: (u8, String, f64) = admin
        .query_first("SELECT @@GLOBAL.slow_query_log, @@GLOBAL.log_output, @@GLOBAL.long_query_time")
        .await
        .unwrap()
        .unwrap();
    for sql in [
        format!("DROP DATABASE IF EXISTS {DATABASE}"),
        format!("CREATE DATABASE {DATABASE}"),
        format!("USE {DATABASE}"),
        "CREATE TABLE orders(order_no INT PRIMARY KEY, customer VARCHAR(20))".into(),
        "INSERT INTO orders VALUES (1,'a'),(2,'b'),(3,'c'),(9,'d')".into(),
        "CREATE PROCEDURE prepared_call() SELECT 1".into(),
        "SET GLOBAL log_output='TABLE'".into(),
        "SET GLOBAL slow_query_log=ON".into(),
        "SET GLOBAL long_query_time=0".into(),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let mut client = fixture().connector.connect_unconfigured().await.unwrap();
    client.query_drop(format!("USE {DATABASE}")).await.unwrap();
    let _: Option<String> = client.query_first("SELECT customer FROM orders WHERE order_no=1").await.unwrap();
    for id in [1, 2, 9] {
        let customer: Option<String> =
            client.exec_first("SELECT customer FROM orders WHERE order_no=?", (id,)).await.unwrap();
        assert!(customer.is_some());
    }
    client.exec_drop("UPDATE orders SET customer=? WHERE order_no=?", ("d", 2)).await.unwrap();
    client.exec_drop("CALL prepared_call()", ()).await.unwrap();
    for sql in ["PREPARE typed FROM 'DELETE FROM orders WHERE order_no=?'", "SET @id=3", "EXECUTE typed USING @id"] {
        client.query_drop(sql).await.unwrap();
    }
    client.disconnect().await.unwrap();

    let provider =
        crate::MysqlProvider::new(&ConnectionSpec { database: Some(DATABASE.into()), ..fixture_spec() }).unwrap();
    // The second scan also finds what the first one left.
    scan(&provider).await;
    let queries = scan(&provider).await;
    capture(&provider, MysqlSnapshotKind::StatementCounters).await;
    let (_, _, definitions) = capture(&provider, MysqlSnapshotKind::StatementDefinitions).await;
    for sql in [
        format!("SET GLOBAL slow_query_log={}", log.0),
        format!("SET GLOBAL log_output='{}'", log.1),
        format!("SET GLOBAL long_query_time={}", log.2),
        format!("DROP DATABASE {DATABASE}"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    admin.disconnect().await.unwrap();

    let texts: Vec<_> = queries.iter().map(|query| (query.text.trim_end(), query.executions)).collect();
    let runs = |text: &str| {
        let mut runs: Vec<_> = texts.iter().filter(|(of, _)| *of == text).map(|(_, runs)| *runs).collect();
        runs.sort_by(f64::total_cmp);
        runs
    };
    // The text that was sent as it is has a digest of its own.
    assert_eq!(runs(READ), if counted { vec![1.0, 3.0] } else { vec![1.0] }, "{version}: {texts:?}");
    for (text, known) in [(WRITE, counted), ("CALL `prepared_call` ( )", counted), (TYPED, counted)] {
        assert_eq!(runs(text).len(), usize::from(known), "{version}, {text}: {texts:?}");
    }
    let by_its_name = texts.iter().any(|(text, _)| text.starts_with("EXECUTE `typed`"));
    assert_eq!(by_its_name, !counted, "{version}: {texts:?}");
    assert!(!texts.iter().any(|(text, _)| is_own(text)), "{version}: {texts:?}");
    for read in queries.iter().filter(|query| query.text.trim_end() == READ) {
        assert!(read.plan.is_some(), "{version}: the slow log has its values, and {} runs", read.executions);
    }

    let definitions: Vec<_> = definitions
        .iter()
        .filter_map(|record| match &record.record {
            MysqlSnapshotRow::StatementDefinition(definition) => definition.sql.whole_text().map(str::trim_end),
            _ => None,
        })
        .collect();
    assert_eq!(definitions.iter().filter(|text| **text == READ).count(), 1 + usize::from(counted), "{definitions:?}");
    assert!(!definitions.iter().any(|text| text.starts_with("EXECUTE SELECT")), "{version}: {definitions:?}");
}
