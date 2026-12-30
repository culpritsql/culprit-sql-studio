//! A change of many tables can hold all of them for as long as it waits for one more. A list of the tables keeps the others,
//! says which ones it couldn't look at, and doesn't wait for each of them.
use super::*;
use culprit_model::coverage::UnopenedTables;
use std::time::{Duration, Instant};
use support::Queryable;

const LOCKED: usize = 200;
/// One wait for each table would take minutes.
const LONGEST_READ: Duration = Duration::from_secs(5);
const RENAMING: &str = "SELECT ID FROM information_schema.PROCESSLIST WHERE STATE='Waiting for table metadata lock' \
     AND INFO LIKE 'RENAME TABLE locked_000 %'";

fn locked(number: usize) -> String {
    format!("locked_{number:03}")
}

async fn in_the_database(fixture: &OwnedServer) -> support::Conn {
    let mut session = fixture.control().await;
    session.query_drop("USE culprit_smoke").await.unwrap();
    session
}

/// What the read saw, and which tables it says it couldn't look at.
async fn listed(fixture: &OwnedServer, captures: &mut OwnedCaptures, dataset: SnapshotDataset) -> Listed {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: Default::default(),
    };
    let began = Instant::now();
    let captured = fixture.capture_request(captures, "locked-tables", request).await;
    let took = began.elapsed();
    assert!(took < LONGEST_READ, "{dataset:?} took {took:?}");
    let snapshot = captured.source().unwrap().observation.snapshot().unwrap();
    let [coverage] = &snapshot.sources[..] else { panic!("{dataset:?} has one source") };
    let rows = captured.records.iter().map(|row| serde_json::to_string(&row.record).unwrap()).collect();
    Listed { rows, unopened: coverage.unopened_tables.clone() }
}

struct Listed {
    rows: Vec<String>,
    unopened: Option<UnopenedTables>,
}

impl Listed {
    fn has(&self, table: &str) -> bool {
        self.rows.iter().any(|row| row.contains(table))
    }

    fn locked(&self) -> usize {
        (0..LOCKED).filter(|number| self.has(&locked(*number))).count()
    }
}

#[tokio::test]
#[ignore = "requires an owned server"]
async fn a_change_that_holds_many_tables_costs_a_list_only_those_and_no_time() {
    let fixture = OwnedServer::open();
    let mut control = in_the_database(&fixture).await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let opens_each_table = version.contains("MariaDB");
    let columns = "(id INT AUTO_INCREMENT PRIMARY KEY, amount INT, KEY by_amount (amount))";
    for number in 0..LOCKED {
        control.query_drop(format!("CREATE TABLE {} {columns}", locked(number))).await.unwrap();
    }
    control.query_drop(format!("CREATE TABLE nobody_has_it {columns}")).await.unwrap();
    control.query_drop("CREATE TABLE without_a_key (amount INT)").await.unwrap();
    // The server takes the tables of a change in the order of their names, and holds them until it has the last one.
    control.query_drop(format!("CREATE TABLE z_in_use {columns}")).await.unwrap();
    let mut forgotten = in_the_database(&fixture).await;
    forgotten.query_drop("BEGIN").await.unwrap();
    forgotten.query_drop("SELECT COUNT(*) FROM z_in_use").await.unwrap();
    let names = (0..LOCKED).map(locked).chain(["z_in_use".to_owned()]);
    let change = names.map(|name| format!("{name} TO {name}_old")).collect::<Vec<_>>().join(", ");
    let mut migration = in_the_database(&fixture).await;
    let renames = tokio::spawn(async move { migration.query_drop(format!("RENAME TABLE {change}")).await });
    let waits = Instant::now();
    let renaming: u64 = loop {
        if let Some(session) = control.query_first(RENAMING).await.unwrap() {
            break session;
        }
        assert!(waits.elapsed() < LONGEST_READ, "the change doesn't wait for the last table");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let mut captures = OwnedCaptures::new().unwrap();
    let mut seen = vec![];
    for dataset in [SnapshotDataset::Tables, SnapshotDataset::Indexes, SnapshotDataset::Sequences] {
        seen.push((dataset, listed(&fixture, &mut captures, dataset).await));
    }

    control.query_drop(format!("KILL QUERY {renaming}")).await.unwrap();
    assert!(renames.await.unwrap().is_err(), "the change was stopped");
    forgotten.query_drop("ROLLBACK").await.unwrap();
    let after = listed(&fixture, &mut captures, SnapshotDataset::Tables).await;
    let names = (0..LOCKED).map(locked).chain(["nobody_has_it", "without_a_key", "z_in_use"].map(str::to_owned));
    control.query_drop(format!("DROP TABLE {}", names.collect::<Vec<_>>().join(", "))).await.unwrap();

    for (dataset, list) in &seen {
        assert!(list.has("nobody_has_it"), "{dataset:?} on {version} lost a table that nobody has locked");
        if !opens_each_table {
            assert_eq!((list.locked(), &list.unopened), (LOCKED, &None), "{dataset:?} on {version}");
            continue;
        }
        let unopened = list.unopened.as_ref().unwrap_or_else(|| panic!("{dataset:?} on {version} names no table"));
        assert_eq!((list.locked(), unopened.count), (0, LOCKED as u64), "{dataset:?} on {version}: {unopened:?}");
        // The list of indexes can't tell a locked table from one that has none.
        if *dataset != SnapshotDataset::Indexes {
            assert_eq!(unopened.names, (0..LOCKED).map(locked).collect::<Vec<_>>(), "{dataset:?} on {version}");
        }
    }
    let (_, tables) = &seen[0];
    assert!(tables.has("without_a_key"), "{version}: it has no key, and nobody has it locked");
    assert_eq!((after.locked(), after.unopened), (LOCKED, None), "{version}: nobody holds them any more");
}
