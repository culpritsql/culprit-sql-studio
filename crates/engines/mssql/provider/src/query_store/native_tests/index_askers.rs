//! Which queries ask for a missing index, on a server of every release. SQL Server 2017 suggests indexes too, but it doesn't
//! know for which queries.
use super::*;
use culprit_mssql_knowledge::query_store::reads::workload::history::fixture::from_query_store;

const SETUP: &str = "CREATE TABLE dbo.unindexed(id int NOT NULL PRIMARY KEY,customer int NOT NULL,note char(200) NOT NULL);
INSERT dbo.unindexed(id,customer,note) SELECT n,n%1000,'' FROM (SELECT TOP(20000) ROW_NUMBER() OVER(ORDER BY a.object_id) AS n
 FROM sys.all_columns a CROSS JOIN sys.all_columns b) numbers";
/// A statement with only one possible plan gets no suggestion, so this one joins and groups.
const ASKS: &str =
    "SELECT o.note FROM dbo.unindexed w JOIN dbo.unindexed o ON o.id=w.id WHERE w.customer=7 GROUP BY o.note";

/// The list has room for one query, and that is the one that filled the table.
#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn the_history_lists_who_asks_for_an_index_or_says_that_the_server_does_not_know() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let database = format!("culprit_askers_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let mut admin =
        crate::test_support::connect(&config(port, "master", &password, "culprit"), SessionKind::User).await.unwrap();
    let major = "SELECT CONVERT(int,SERVERPROPERTY('ProductMajorVersion')) AS major";
    let major = crate::conn::query_one(&mut admin, major).await.unwrap().f64("major").unwrap();
    batch(&mut admin, &format!("CREATE DATABASE [{database}]")).await;
    let history = "SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE,QUERY_CAPTURE_MODE=ALL)";
    batch(&mut admin, &format!("ALTER DATABASE [{database}] {history}")).await;
    let login = config(port, &database, &password, "index-askers-fixture");
    let mut application = crate::test_support::connect(&login, SessionKind::User).await.unwrap();
    crate::test_support::query_store_ready(&mut application).await;
    batch(&mut application, SETUP).await;
    batch(&mut application, ASKS).await;
    batch(&mut application, "EXEC sys.sp_query_store_flush_db").await;

    let pool = Arc::new(Pool::new(config(port, &database, &password, "culprit"), None));
    let mut reader = crate::query_store::reader::open(pool);
    let options = SnapshotOptions { top_queries: 1, plans: 0, ..Default::default() }.with_window_minutes(60).unwrap();
    let read = from_query_store(&mut reader, &options).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    application.close().await.unwrap();
    batch(&mut admin, &format!("ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("DROP DATABASE [{database}]")).await;

    let read = read.unwrap();
    let texts = read.workload.queries.iter().map(|query| query.text.as_str()).collect::<Vec<_>>();
    let unknown = culprit_model::message!("provider.mssql.query_store.requesters_unavailable");
    let says_so = read.coverage.into_parts().2.iter().any(|note| note.message.message() == unknown);
    let is_listed = texts.iter().any(|text| text.contains("WHERE w.customer="));
    let knows = major >= 15.0;
    assert_eq!((is_listed, says_so), (knows, !knows), "SQL Server {major}: {texts:?}");
}
