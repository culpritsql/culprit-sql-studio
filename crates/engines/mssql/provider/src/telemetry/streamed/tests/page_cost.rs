//! What a part of the catalog costs on a real SQL Server, in logical reads. Its times would depend on the machine.
use super::*;
use crate::{
    conn::{Pool, SessionKind},
    read::{Parameter, ReadSession},
    test_support::{batch, config},
};
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::{
    catalog::{
        reads::{capture::CatalogRecipe, indexes::Indexes, tables::Tables},
        sql::CatalogWindow,
    },
    reads::{DatasetRead, DeclaredRead, Paged, PagedRead},
};
use culprit_protocol::{CollectionSubject, list_parts::NEW_PART};
use futures_util::FutureExt;
use std::{
    panic::AssertUnwindSafe,
    time::{SystemTime, UNIX_EPOCH},
};

const TABLES: usize = 1_500;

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
async fn a_part_of_the_catalog_reads_only_what_belongs_to_its_tables() {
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
        max_queries: crate::capture_budgets::bounded("mssql.tables", &CollectionBudget::upper_limits()).max_queries,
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
        kept_failures: Default::default(),
    };
    let mut asking = session();
    let tables = crate::tables::Layout::read(&mut asking, true).await.unwrap();
    let used = crate::indexes::IndexState::Use;
    let indexes = crate::indexes::Layout::read(&mut asking, used, MAX_CATALOG_EXPRESSION_BYTES).await.unwrap();
    assert_eq!(asking.close().await, SourceShutdown::Quiescent);
    let about = |read, window| match read {
        DeclaredRead::Tables => Tables::query(&tables, window),
        _ => Indexes::query(&indexes, window),
    };
    for (read, rows_of_a_table) in [(DeclaredRead::Tables, 1), (DeclaredRead::Indexes, 3)] {
        let mut reader = session();
        let limit = (TABLES * rows_of_a_table) as i64 + 1;
        let ids =
            |rows: &[Rec]| rows.iter().map(|row| crate::read::integer(row, "object_id").unwrap()).collect::<Vec<_>>();
        let (all, before) = cost(&mut reader, &about(read, CatalogWindow::All), &[limit]).await;
        let mut numbers = ids(&all);
        assert!(numbers.is_sorted());
        numbers.dedup();
        assert_eq!((all.len(), numbers.len()), (TABLES * rows_of_a_table, TABLES));
        let part =
            |tables: &[i64]| all.iter().filter(|row| tables.contains(&ids(std::slice::from_ref(*row))[0])).count();
        for first in [0, TABLES - 500] {
            let tables = &numbers[first..first + 500];
            let between = [limit, tables[0], tables[499]];
            let (rows, reads) = cost(&mut reader, &about(read, CatalogWindow::Between), &between).await;
            assert!(rows.len() == part(tables) && ids(&rows).iter().all(|id| tables.contains(id)));
            eprintln!("{read:?}: {before} logical reads for all tables, {reads} for 500 from {first}");
            assert!(reads * 2 < before, "{read:?} from {first}");
        }
        let some = numbers.iter().copied().step_by(TABLES / NEW_PART).take(NEW_PART).collect::<Vec<_>>();
        let these = [vec![limit], some.clone()].concat();
        let (rows, reads) = cost(&mut reader, &about(read, CatalogWindow::These), &these).await;
        assert!(rows.len() == part(&some) && ids(&rows).iter().all(|id| some.contains(id)));
        eprintln!("{read:?}: {reads} for {NEW_PART} new ones");
        assert!(reads * 2 < before, "{read:?}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);

        let ids = match read {
            DeclaredRead::Tables => whole::<Tables>(opening(), session(), |table| (table.identity.object_id, 0)).await,
            _ => {
                let key = |index: &<Indexes as CatalogRecipe>::Row| (index.parent_object.object_id, index.index_id);
                whole::<Indexes>(opening(), session(), key).await
            }
        };
        assert!(ids.is_sorted_by(|before, after| before < after));
        assert_eq!(ids.len(), TABLES * rows_of_a_table);
    }
}

/// The keys of all rows, in the order in which they came.
async fn whole<R: PagedRead<Header: 'static, Row: 'static>>(
    opening: Opening,
    session: ReadSession,
    key: impl Fn(&<R as DatasetRead>::Row) -> (u32, u32),
) -> Vec<(u32, u32)> {
    let mut whole = Paged::<R>::default().declare(opening, OnSession(session));
    whole.describe().await.unwrap();
    whole.begin().await.unwrap();
    let mut keys = Vec::new();
    loop {
        let batch = whole.next_batch().await.unwrap();
        keys.extend(batch.rows.iter().map(&key));
        if batch.complete {
            break;
        }
    }
    let scopes = whole.recheck().await.unwrap().scopes;
    assert!(matches!(scopes.as_slice(), [scope] if scope.is_whole()));
    assert_eq!(whole.close().await, SourceShutdown::Quiescent);
    keys
}
