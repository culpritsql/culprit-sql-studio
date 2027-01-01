//! A server that keeps every name in lower case, like MySQL on Windows and in many clusters (`lower_case_table_names` is 1).
//! People still write the names as they like.
use super::native_tests::{LockScene, activity, fixture_spec, refused_activity};
use culprit_model::coverage::sources;
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_protocol::{activity::ActivityWaitOwner, connection::ConnectionSpec};
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};

#[tokio::test]
#[ignore = "requires an owned MySQL/MariaDB server with lower_case_table_names=1"]
async fn the_sessions_statements_and_locks_of_a_database_are_found_however_somebody_writes_its_name() {
    let provider =
        crate::MysqlProvider::new(&ConnectionSpec { database: Some("Culprit_Smoke".into()), ..fixture_spec() })
            .unwrap();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let folds: u64 = admin.query_first("SELECT @@lower_case_table_names").await.unwrap().unwrap();
    assert_eq!(folds, 1, "{version}");
    let listed = LockScene::list_locks(&mut admin, true).await;
    let opts = OptsBuilder::from_opts(admin.opts().clone());
    let mut holder = Conn::new(opts.clone().db_name(Some("CULPRIT_SMOKE"))).await.unwrap();
    for sql in ["SELECT COUNT(*) FROM Culprit_Smoke.Smoke_Rows WHERE id=-7", "LOCK TABLES Smoke_Rows READ"] {
        holder.query_drop(sql).await.unwrap();
    }
    let mut waiter = Conn::new(opts.db_name(Some("culprit_Smoke"))).await.unwrap();
    let (owner, id) = (holder.id().to_string(), waiter.id().to_string());
    let waiting = tokio::spawn(async move {
        waiter.query_drop("DELETE FROM SMOKE_ROWS WHERE id=-7").await.unwrap();
        waiter.disconnect().await.unwrap();
    });

    let answer = LockScene::asked(&provider, &id).await.unwrap();
    let row = answer.frame.rows.iter().find(|row| row.key.session.id == id).expect("whoever waits");
    let owners = row.wait.iter().flat_map(|wait| &wait.owners).collect::<Vec<_>>();
    assert!(
        matches!(owners.as_slice(), [ActivityWaitOwner::Session { id, .. }] if *id == owner),
        "{version}: {owners:?}"
    );
    let live = provider.live().await.unwrap();
    let row = live.sessions.iter().find(|row| row.id == id).expect("whoever waits");
    assert_eq!(row.blocked_by.as_ref(), Some(&owner), "{version}: live");
    let (frame, _) = activity(&provider).await;
    assert!(frame.rows.iter().any(|row| row.key.session.id == id), "{version}: the poll");

    let options = SnapshotOptions { plans: 0, top_queries: 10_000, ..Default::default() };
    let scan = provider.acquire("lower-case", &options, |_, _| unreachable!("it selects no native failures")).await;
    let scan = scan.unwrap();
    let snapshot = scan.base().fields();
    let workload = snapshot.workload.as_ref().expect("its statements");
    assert!(workload.queries.iter().any(|query| query.text.contains("Smoke_Rows")), "{version}: the statements");
    let table = snapshot.tables.iter().find(|table| table.name == "smoke_rows").expect("the table");
    assert!(table.inserts.is_some_and(|rows| rows >= 100.0), "{version}: {:?}", table.inserts);

    holder.disconnect().await.unwrap();
    waiting.await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();
}

/// The server says what changed under its own name for the database.
#[tokio::test]
#[ignore = "requires an owned MySQL/MariaDB server with lower_case_table_names=1"]
async fn the_changes_of_a_database_are_found_however_somebody_writes_its_name() {
    let provider =
        crate::MysqlProvider::new(&ConnectionSpec { database: Some("CULPRIT_Smoke".into()), ..fixture_spec() })
            .unwrap();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let now = "SELECT DATE_FORMAT(UTC_TIMESTAMP(),'%Y-%m-%dT%H:%i:%sZ')";
    let since: String = admin.query_first(now).await.unwrap().unwrap();
    for sql in ["DO SLEEP(1.1)", "CREATE TABLE Culprit_Smoke.New_Rows(id INT PRIMARY KEY)"] {
        admin.query_drop(sql).await.unwrap();
    }
    let changes = provider.recorded_changes(&since).await.unwrap();
    admin.query_drop("DROP TABLE Culprit_Smoke.New_Rows").await.unwrap();
    admin.disconnect().await.unwrap();
    let found = changes.iter().map(|change| change.subject.as_str()).collect::<Vec<_>>();
    assert!(found.contains(&"culprit_smoke.new_rows"), "{version}: {found:?}");
}

/// The server has no small letter for `ẞ` in some of its lists, and one in others. An empty list would look like an idle
/// database.
#[tokio::test]
#[ignore = "requires an owned MySQL/MariaDB server with lower_case_table_names=1"]
async fn a_database_whose_name_the_lists_spell_in_two_ways_is_found_and_says_what_is_unknown() {
    const DATABASE: &str = "culprit_ẞtore";
    let mut admin = LockScene::connect(&crate::MysqlProvider::new(&fixture_spec()).unwrap()).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    for sql in [
        format!("CREATE DATABASE IF NOT EXISTS `{DATABASE}`"),
        format!("CREATE TABLE IF NOT EXISTS `{DATABASE}`.stock(id INT PRIMARY KEY)"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let spec = ConnectionSpec { database: Some(DATABASE.into()), ..fixture_spec() };
    let provider = crate::MysqlProvider::new(&spec).unwrap();
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let scan = provider.acquire("rare-letter", &options, |_, _| unreachable!("it selects no native failures")).await;
    let poll = refused_activity(&provider).await;
    admin.query_drop(format!("DROP DATABASE `{DATABASE}`")).await.unwrap();
    admin.disconnect().await.unwrap();

    let scan = scan.unwrap();
    let snapshot = scan.base().fields();
    let tables = snapshot.tables.iter().map(|table| table.name.as_str()).collect::<Vec<_>>();
    assert_eq!(tables, ["stock"], "{version}: the catalog has only one name for it");
    let statements = scan.base().source_outcome(sources::WORKLOAD).expect("its statements");
    let reason = statements.reason.as_ref().expect("why they are unknown").text();
    for said in [reason, &poll.message] {
        assert!(said.contains("doesn't turn into lower case everywhere"), "{version}: {said}");
    }
}
