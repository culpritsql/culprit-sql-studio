//! What a page of the catalog costs on a real SQL Server, in logical reads. Its times would depend on the machine.
use super::*;
use crate::{
    conn::{Pool, SessionKind},
    read::{Parameter, ReadSession},
    test_support::{batch, config},
};
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::{
    catalog::{
        capture::{CatalogRead, CatalogRow},
        reads::capture::CatalogRequest,
    },
    session::StreamQuery,
};
use culprit_protocol::{CollectionSubject, SnapshotScope};
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{
    panic::AssertUnwindSafe,
    time::{SystemTime, UNIX_EPOCH},
};

const TABLES: usize = 1_500;

/// Asks the stream for its first page and doesn't read it.
struct FirstPage(ReadSession);
impl<Header: Send + Sync + 'static, Row: Send + 'static> StreamHolder<Header, Row> for FirstPage {
    type Held = LocalBoxFuture<'static, (ReadSession, StreamQuery)>;
    fn hold(mut self, mut stream: impl StreamDeclaration<Header = Header, Row = Row> + 'static) -> Self::Held {
        Box::pin(async move {
            stream.describe(&mut self.0).await.unwrap();
            let page = stream.begin(&mut self.0).await.unwrap().unwrap();
            (self.0, page)
        })
    }
}

async fn logical_reads(reader: &mut ReadSession) -> i64 {
    let sql = "SELECT logical_reads FROM sys.dm_exec_sessions WHERE session_id=@@SPID";
    crate::read::integer(&reader.query(sql, vec![], 1).await.unwrap()[0], "logical_reads").unwrap()
}

/// The rows of a statement and what it read. Its first run compiles, so that one doesn't count.
async fn cost(reader: &mut ReadSession, sql: &str, parameters: &[i64]) -> (Vec<Rec>, i64) {
    let limit = parameters[0] as usize;
    let parameters = || parameters.iter().copied().map(Parameter::Integer).collect::<Vec<_>>();
    reader.query(sql, parameters(), limit).await.unwrap();
    let before = logical_reads(reader).await;
    let rows = reader.query(sql, parameters(), limit).await.unwrap();
    (rows, logical_reads(reader).await - before)
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server 2022, the only boxed version whose catalogs a capture reads, and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_page_of_the_catalog_reads_no_more_than_the_statement_over_the_whole_database() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let master = Arc::new(Pool::new(config(port, "master", &password, "culprit"), None));
    let mut admin = master.connect(SessionKind::User).await.unwrap();
    let database = format!("culprit_pages_{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis());
    batch(&mut admin, &format!("CREATE DATABASE [{database}]")).await;
    let compared = AssertUnwindSafe(compare_pages(port, &password, &database)).catch_unwind().await;
    let sql = "SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE";
    batch(&mut admin, &format!("ALTER DATABASE [{database}] {sql} [{database}]")).await;
    if let Err(failure) = compared {
        std::panic::resume_unwind(failure);
    }
}

async fn compare_pages(port: u16, password: &str, database: &str) {
    let pool = Arc::new(Pool::new(config(port, database, password, "culprit"), None));
    let mut app = pool.connect(SessionKind::User).await.unwrap();
    for from in (0..TABLES).step_by(100) {
        batch(
            &mut app,
            &format!(
                r#"SET NOCOUNT ON; DECLARE @i int={from},@sql nvarchar(max);
WHILE @i<{from}+100
BEGIN
 SET @sql=CONCAT(N'CREATE TABLE dbo.t',@i,N'(id int IDENTITY PRIMARY KEY,a int,b int,INDEX a(a),INDEX b(b) INCLUDE(a));INSERT dbo.t',@i,N'(a,b) VALUES(1,2);');
 EXEC(@sql); SET @i+=1;
END;"#
            ),
        )
        .await;
    }
    let budget = CollectionBudget {
        max_snapshot_rows: 10_000,
        statement_timeout_ms: 30_000,
        total_timeout_ms: 120_000,
        max_queries: 100,
        page_bytes: 8 * 1024 * 1024,
        ..CollectionBudget::default()
    };
    let session = || ReadSession::new(pool.clone(), budget.clone());
    let opening = || Opening {
        subject: CollectionSubject::Database,
        budget: budget.clone(),
        host: "127.0.0.1".into(),
        port,
        approval: None,
    };
    let indexes = crate::indexes::Layout { with_dmvs: true, expression_limit: MAX_CATALOG_EXPRESSION_BYTES };
    for (read, whole) in [
        (CatalogRead::Tables, crate::tables::select_sql(&crate::tables::Layout::new(true))),
        (CatalogRead::Indexes, crate::indexes::select_sql(&indexes)),
    ] {
        let request = CatalogRequest { read, after: None };
        let (mut reader, page) = request.clone().declare(opening(), FirstPage(session())).await;
        // One key for tables and two for indexes.
        let start = |rows: i64, from: i64| [vec![rows, from], vec![0; page.parameters.len() - 2]].concat();
        for rows in [50, 200, 1_000] {
            let (expected, before) = cost(&mut reader, &whole, &[rows]).await;
            let (first, reads) = cost(&mut reader, &page.sql, &start(rows, i64::from(i32::MIN))).await;
            let ids = |rows: &[Rec]| {
                rows.iter().map(|row| crate::read::integer(row, "object_id").unwrap()).collect::<Vec<_>>()
            };
            assert_eq!(ids(&first), ids(&expected));
            let (late, late_reads) = cost(&mut reader, &page.sql, &start(rows, *ids(&first).last().unwrap() + 1)).await;
            assert_eq!(
                late.len(),
                if read == CatalogRead::Tables { rows.min(TABLES as i64 - rows) } else { rows } as usize
            );
            eprintln!("{read:?}, {rows} rows: {before} logical reads, as a page {reads}, the next page {late_reads}");
            assert!(reads.max(late_reads) * 10 <= before * 11, "{read:?}, {rows} rows");
        }
        // A table that is dropped between the two halves of the statement leaves one row less than the page had.
        let short = page.sql.replacen("COUNT(*)\nFROM (SELECT TOP", "COUNT(*)+1\nFROM (SELECT TOP", 1);
        assert_ne!(short, page.sql);
        let parameters = start(50, i64::from(i32::MIN)).into_iter().map(Parameter::Integer).collect();
        let changed = reader.query(&short, parameters, 50).await.unwrap_err();
        assert_eq!(changed.stop(), Some(CollectionStop::SourceChanged));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);

        let mut whole = request.declare(opening(), OnSession(session()));
        whole.describe().await.unwrap();
        whole.begin().await.unwrap();
        let mut ids = Vec::new();
        loop {
            let batch = whole.next_batch().await.unwrap();
            ids.extend(batch.rows.iter().map(|row| match row {
                CatalogRow::Table(table) => (table.identity.object_id, 0),
                CatalogRow::Index(index) => (index.parent_object.object_id, index.index_id),
                _ => panic!("not a table or an index"),
            }));
            if batch.complete {
                break;
            }
        }
        assert!(ids.is_sorted_by(|before, after| before < after));
        assert_eq!(ids.len(), if read == CatalogRead::Tables { TABLES } else { TABLES * 3 });
        let scopes = whole.recheck().await.unwrap().scopes;
        assert!(matches!(scopes.as_slice(), [SnapshotScope::Available { complete: true, .. }]));
        assert_eq!(whole.close().await, SourceShutdown::Quiescent);
    }
}
