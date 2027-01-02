//! What a table is called in a database that the connection isn't in, on a server of every release.
use crate::{
    conn::{Pool, SessionKind, query_one},
    read::{ReadError, ReadSession},
    test_support::{batch, config, connect},
    value::Rec,
};
use culprit_mssql_knowledge::activity::reads::held::page_targets::sql::{names_elsewhere, tables};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn number(row: &Rec, column: &str) -> i32 {
    row.string(column).parse().unwrap()
}

/// The names of these tables in the order of their numbers, and how long that took.
async fn names(pool: &Arc<Pool>, login: Option<&str>, asked: [(u32, i32); 3]) -> (Vec<Option<String>>, Duration) {
    let question = match login {
        Some(login) => format!("EXECUTE AS LOGIN=N'{login}';\n{}\nREVERT;", names_elsewhere()),
        None => names_elsewhere(),
    };
    let mut reader = ReadSession::new(pool.clone(), CollectionBudget::default());
    let began = Instant::now();
    let rows = reader.query(&question, tables(&asked.into()).unwrap(), asked.len()).await;
    let took = began.elapsed();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let mut found: Vec<_> = rows
        .map_err(ReadError::into_error)
        .unwrap()
        .iter()
        .map(|row| {
            let [schema, name] = ["schema_name", "object_name"].map(|column| row.str(column));
            (number(row, "object_id"), schema.zip(name).map(|(schema, name)| format!("{schema}.{name}")))
        })
        .collect();
    found.sort();
    (found.into_iter().map(|(_, name)| name).collect(), took)
}

/// A session that changes a table keeps its name back from everybody until its transaction ends. Then only this name is
/// missing, and at once. A login that may not see the tables there gets no name either.
#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_table_of_another_database_is_named_unless_somebody_changes_it_or_the_login_may_not_see_it() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let other = format!("culprit_names_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let mut admin = connect(&config(port, "master", &password, "culprit-names"), SessionKind::User).await.unwrap();
    batch(&mut admin, &format!("CREATE DATABASE [{other}]")).await;
    batch(&mut admin, &format!("CREATE LOGIN [{other}] WITH PASSWORD=N'{password}'")).await;
    let mut inside = connect(&config(port, &other, &password, "culprit-names"), SessionKind::User).await.unwrap();
    batch(&mut inside, "CREATE SCHEMA sales").await;
    batch(&mut inside, "CREATE TABLE sales.orders(id int);CREATE TABLE sales.customers(id int)").await;
    let ids = "SELECT CONVERT(int,DB_ID()) AS d,OBJECT_ID(N'sales.orders') AS o,OBJECT_ID(N'sales.customers') AS c";
    let ids = query_one(&mut inside, ids).await.unwrap();
    let (orders, customers) = (number(&ids, "o"), number(&ids, "c"));
    let database = u32::try_from(number(&ids, "d")).unwrap();
    let asked = [(database, 1_999_999), (database, orders), (database, customers)];
    let in_order = |orders_name: Option<&str>, customers_name: Option<&str>| {
        let mut named = [(1_999_999, None), (orders, orders_name), (customers, customers_name)];
        named.sort();
        named.map(|(_, name)| name.map(str::to_owned)).to_vec()
    };

    let pool = Arc::new(Pool::new(config(port, "master", &password, "culprit"), None));
    let (seen, _) = names(&pool, None, asked).await;
    let (hidden, _) = names(&pool, Some(&other), asked).await;
    batch(&mut inside, "BEGIN TRANSACTION;ALTER TABLE sales.orders ADD note int").await;
    let (during_a_change, took) = names(&pool, None, asked).await;
    batch(&mut inside, "ROLLBACK").await;
    drop(inside);
    batch(&mut admin, &format!("ALTER DATABASE [{other}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("DROP DATABASE [{other}];DROP LOGIN [{other}]")).await;

    assert_eq!(seen, in_order(Some("sales.orders"), Some("sales.customers")));
    assert_eq!(hidden, [None, None, None]);
    assert_eq!(during_a_change, in_order(None, Some("sales.customers")));
    assert!(took < Duration::from_secs(1), "it waited {took:?} for the table");
}
