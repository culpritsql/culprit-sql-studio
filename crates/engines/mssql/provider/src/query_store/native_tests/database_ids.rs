//! Whether the IDs that say whose history it is stay with their database, on a server of every release.
use super::*;
use crate::{
    conn::MsClient,
    read::ReadSession,
    test_support::{connect, session_id},
};
use culprit_mssql_knowledge::database_identity::acquisition::DatabaseAcquisition;
use culprit_protocol::QueryIdGeneration;

/// Whose query IDs the history of this database has.
async fn owner_of(port: u16, password: &str, database: &str) -> String {
    let pool = Arc::new(Pool::new(config(port, database, password, "culprit"), None));
    // The first connection to a new database takes longer than a read may.
    let warmed = pool.get_observed(None, None, &pool.connecting()).await.unwrap();
    pool.put(warmed);
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let read = DatabaseAcquisition::read(&mut reader, "127.0.0.1", port).await;
    let ids = read.and_then(|database| database.query_id_generation());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let QueryIdGeneration::Known { id } = ids.unwrap() else { panic!("nobody knows whose history {database} has") };
    id
}

async fn files(client: &mut MsClient, database: &str) -> [String; 2] {
    let file = |kind| {
        format!(
            "SELECT physical_name AS found FROM sys.master_files WHERE database_id=DB_ID(N'{database}') AND type={kind}"
        )
    };
    let data = crate::conn::query_one(client, &file(0)).await.unwrap().string("found");
    [data, crate::conn::query_one(client, &file(1)).await.unwrap().string("found")]
}

/// A restart of the server does to a database what `OFFLINE` and `ONLINE` do. A test can't restart the server of the others.
#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_moved_database_keeps_its_history_and_a_restored_or_copied_one_begins_another() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let first = format!("culprit_ids_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let (renamed, copy) = (format!("{first}_renamed"), format!("{first}_copy"));
    let backup = format!("/var/opt/mssql/data/{first}.bak");
    let mut admin =
        connect(&config(port, "master", &password, "culprit-database-ids"), SessionKind::User).await.unwrap();
    batch(&mut admin, &format!("CREATE DATABASE [{first}]")).await;
    let original = owner_of(port, &password, &first).await;

    batch(&mut admin, &format!("ALTER DATABASE [{first}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("ALTER DATABASE [{first}] MODIFY NAME=[{renamed}]")).await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET MULTI_USER")).await;
    let after_rename = owner_of(port, &password, &renamed).await;

    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET OFFLINE WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET ONLINE")).await;
    let after_restart = owner_of(port, &password, &renamed).await;

    let [data, log] = files(&mut admin, &renamed).await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("EXEC sys.sp_detach_db N'{renamed}'")).await;
    batch(&mut admin, &format!("CREATE DATABASE [{renamed}] ON (FILENAME=N'{data}'),(FILENAME=N'{log}') FOR ATTACH"))
        .await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET MULTI_USER")).await;
    let after_attach = owner_of(port, &password, &renamed).await;

    batch(&mut admin, &format!("BACKUP DATABASE [{renamed}] TO DISK=N'{backup}' WITH INIT")).await;
    batch(
        &mut admin,
        &format!(
            "RESTORE DATABASE [{copy}] FROM DISK=N'{backup}' WITH MOVE N'{first}' TO N'/var/opt/mssql/data/{copy}.mdf',
MOVE N'{first}_log' TO N'/var/opt/mssql/data/{copy}_log.ldf'"
        ),
    )
    .await;
    let of_the_copy = owner_of(port, &password, &copy).await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
    batch(&mut admin, &format!("RESTORE DATABASE [{renamed}] FROM DISK=N'{backup}' WITH REPLACE")).await;
    batch(&mut admin, &format!("ALTER DATABASE [{renamed}] SET MULTI_USER")).await;
    let after_restore = owner_of(port, &password, &renamed).await;
    for database in [&renamed, &copy] {
        batch(&mut admin, &format!("ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")).await;
        batch(&mut admin, &format!("DROP DATABASE [{database}]")).await;
    }

    assert_eq!([after_rename, after_restart, after_attach], [&original; 3].map(String::clone));
    assert!(after_restore != original, "a restored database has other queries behind the same numbers");
    assert!(of_the_copy != original && of_the_copy != after_restore, "a copy is a database of its own");
}

/// Whether somebody else can change the database while it is in use. SQL Server refuses such a change at once or lets it wait
/// for a long time, so one that waits is ended.
async fn goes_through(admin: &mut MsClient, port: u16, password: &str, change: String) -> bool {
    let mut other =
        connect(&config(port, "master", password, "culprit-database-goes"), SessionKind::User).await.unwrap();
    let session = session_id(&mut other).await;
    let changing = tokio::spawn(async move {
        match other.simple_query(change).await {
            Ok(sent) => sent.into_results().await.is_ok(),
            Err(_) => false,
        }
    });
    tokio::time::sleep(Duration::from_secs(3)).await;
    if !changing.is_finished()
        && let Ok(ended) = admin.simple_query(format!("KILL {session}")).await
    {
        // The change can end by itself just before.
        let _ = ended.into_results().await;
    }
    changing.await.unwrap()
}

/// The question about a database reads its row first, and the rest in a second statement. An open connection keeps the
/// database from being renamed or dropped in between. Whoever takes it away by force ends the connection, and then the read
/// has failed and has no half of an answer.
#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_database_cannot_go_unseen_between_the_two_steps_of_the_question_about_it() {
    use culprit_mssql_knowledge::{
        activity::reads::IdentityDetail,
        local_source::{self, Detail},
    };
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let database = format!("culprit_goes_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let mut admin =
        connect(&config(port, "master", &password, "culprit-database-goes"), SessionKind::User).await.unwrap();
    batch(&mut admin, &format!("CREATE DATABASE [{database}]")).await;

    let pool = Arc::new(Pool::new(config(port, &database, &password, "culprit"), None));
    let warmed = pool.get_observed(None, None, &pool.connecting()).await.unwrap();
    pool.put(warmed);
    let question = local_source::query(IdentityDetail::Endpoint, Detail::Authority);
    let slow = question.replacen("SELECT TOP (@P1)", "WAITFOR DELAY '00:00:25';\nSELECT TOP (@P1)", 1);
    assert_ne!(slow, question);
    let asked = tokio::spawn(async move {
        let budget =
            CollectionBudget { statement_timeout_ms: 30_000, total_timeout_ms: 60_000, ..CollectionBudget::default() };
        let mut reader = ReadSession::new(pool, budget);
        let answer = reader.query(&slow, vec![Parameter::Integer(1)], 1).await.map(|rows| rows.len());
        let _ = reader.close().await;
        answer
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    for change in
        [format!("ALTER DATABASE [{database}] MODIFY NAME=[{database}_2]"), format!("DROP DATABASE [{database}]")]
    {
        let went = goes_through(&mut admin, port, &password, change.clone()).await;
        assert!(!went, "somebody reads the database, and this goes through: {change}");
    }
    assert!(!asked.is_finished(), "the question has to run while the database goes");
    batch(&mut admin, &format!("ALTER DATABASE [{database}] SET OFFLINE WITH ROLLBACK IMMEDIATE")).await;
    let answer = asked.await.unwrap();
    batch(&mut admin, &format!("ALTER DATABASE [{database}] SET ONLINE")).await;
    batch(&mut admin, &format!("DROP DATABASE [{database}]")).await;

    assert!(answer.is_err(), "{answer:?} rows, although the database went between the two steps");
}
