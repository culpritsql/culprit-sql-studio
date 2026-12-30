//! Which databases of one server can be mixed up by the names of their counters.
use crate::{
    conn::{Pool, SessionKind},
    local_source::Context,
    read::{ReadError, ReadSession, integer, optional_text},
    test_support::{batch, config, connect},
};
use culprit_mssql_knowledge::resources::{
    performance::DATABASE_PERFORMANCE_NAME_UNITS,
    reads::performance::database::{query, read_current},
};
use culprit_mssql_knowledge::sql_parameter::SqlParameter;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::sync::Arc;

/// How many databases the server takes for the selected one, and which names its counters have.
async fn counters_of(port: u16, password: &str, database: &str) -> (i64, Vec<Option<String>>) {
    let pool = Arc::new(Pool::new(config(port, database, password, "culprit"), None));
    // The first connection to a new database takes longer than a read may.
    let warmed = pool.get_observed(None, None, &pool.connecting()).await.unwrap();
    pool.put(warmed);
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let owner = Context::read(&mut reader, "127.0.0.1", port).await.unwrap();
    let id = SqlParameter::Integer(i64::from(owner.database_id));
    let rows = reader.query(&query(4).unwrap(), vec![id], 4).await.map_err(ReadError::into_error).unwrap();
    let read = read_current(&mut reader, 3, &owner).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let matches = integer(&rows[0], "catalog_matches").unwrap();
    assert_eq!(read.is_ok(), matches == 1, "{database}: {:?}", read.err());
    let names = rows.iter().map(|row| optional_text(row, "native_instance").unwrap());
    (matches, names.map(|name| name.map(|name| name.trim_end().to_owned())).collect())
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn databases_whose_names_begin_alike_have_their_own_counters() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let shop = format!("culprit_names_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let longest = DATABASE_PERFORMANCE_NAME_UNITS;
    // The counters of the last one could be cut to the name of the one before.
    let (whole, cut) = (format!("{shop:x<0$}", longest - 1), format!("{shop:x<longest$}"));
    let mut names: Vec<_> = ["", "_Archive", " Archive", ".Archive"].map(|end| format!("{shop}{end}")).into();
    names.extend([whole.clone(), cut]);
    let mut admin =
        connect(&config(port, "master", &password, "culprit-names-fixture"), SessionKind::User).await.unwrap();
    for (number, name) in names.iter().enumerate() {
        // SQL Server names the file of the log after the database, and that name would be too long.
        let made = format!("{shop}_{number}");
        batch(&mut admin, &format!("CREATE DATABASE [{made}]")).await;
        batch(&mut admin, &format!("ALTER DATABASE [{made}] MODIFY NAME=[{name}]")).await;
    }
    let mut seen = Vec::new();
    for name in &names[..5] {
        seen.push(counters_of(port, &password, name).await);
    }
    for name in &names {
        batch(&mut admin, &format!("ALTER DATABASE [{name}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
        batch(&mut admin, &format!("DROP DATABASE [{name}]")).await;
    }
    for (name, (matches, counters)) in names.iter().zip(&seen).take(4) {
        assert_eq!((*matches, counters), (1, &vec![Some(name.clone()); 3]), "{name}");
    }
    assert_eq!(seen[4], (2, vec![None]), "nobody can tell the counters of {whole} from those of the longer name");
}
