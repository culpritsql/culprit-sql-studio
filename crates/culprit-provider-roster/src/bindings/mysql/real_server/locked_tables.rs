//! A change of many tables can hold all of them for as long as it waits for one more. A list of the tables keeps the others,
//! says which ones it couldn't look at, and doesn't wait for each of them.
use super::*;
use culprit_model::coverage::StateSourceCoverage;
use culprit_mysql_knowledge::{
    catalog::Kind,
    reads::{
        Flavor,
        native::catalog::{HeldTables, tables_query},
    },
};
use std::time::{Duration, Instant};
use support::{Conn, NativeError, Queryable};

const LOCKED: usize = 200;
/// One wait for each table would take minutes.
const LONGEST_READ: Duration = Duration::from_secs(10);
const RENAMING: &str = "SELECT ID FROM information_schema.PROCESSLIST WHERE STATE='Waiting for table metadata lock' \
     AND INFO LIKE 'RENAME TABLE locked_000 %'";

fn locked(number: usize) -> String {
    format!("locked_{number:03}")
}

/// What a server does with a table that a change holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    /// It waits for each one, for the names of the indexes too.
    Mariadb,
    /// It waits for each one that a statement asks for its numbers, and it says which ones are held.
    Mysql8,
    /// It waits for each one until the time of the statement is over. So a list has nothing.
    Mysql57,
}

impl Release {
    async fn of(control: &mut Conn) -> (Self, String) {
        let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
        let release = match Flavor::of_version(&version) {
            Flavor::Mariadb => Self::Mariadb,
            Flavor::Mysql if version.starts_with("5.") => Self::Mysql57,
            Flavor::Mysql => Self::Mysql8,
        };
        (release, version)
    }
}

async fn in_the_database(fixture: &OwnedServer) -> Conn {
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
    Listed { rows, coverage: coverage.clone() }
}

struct Listed {
    rows: Vec<String>,
    coverage: StateSourceCoverage,
}

impl Listed {
    fn has(&self, table: &str) -> bool {
        self.rows.iter().any(|row| row.contains(table))
    }

    fn locked(&self) -> usize {
        (0..LOCKED).filter(|number| self.has(&locked(*number))).count()
    }
}

/// What MySQL 8 answers about a table that it couldn't open. The product recognizes such a row by these two numbers.
async fn says_four_billion_rows_and_no_bytes(control: &mut Conn, version: &str) {
    let sql = tables_query(Flavor::Mysql, version, HeldTables::Asked).replace('?', "'culprit_smoke'");
    let sql = format!("SELECT row_estimate, data_bytes FROM ({sql} AND t.TABLE_NAME='{}') one", locked(0));
    for setting in ["lock_wait_timeout=1", "information_schema_stats_expiry=0"] {
        control.query_drop(format!("SET SESSION {setting}")).await.unwrap();
    }
    let row: Option<(u64, u64)> = control.query_first(sql).await.unwrap();
    assert_eq!(row, Some((u32::MAX.into(), 0)), "{version}");
}

/// MySQL 5.7 can end a list without a row and without an error, although its time was over while it waited for a table. That
/// would be a schema without indexes. Then a warning still says it, and Culprit asks for that one.
async fn says_that_its_time_is_over(control: &mut Conn, version: &str) {
    const NOT_IN_TIME: u16 = 3024;
    for setting in ["lock_wait_timeout=2", "max_execution_time=900"] {
        control.query_drop(format!("SET SESSION {setting}")).await.unwrap();
    }
    for list in [Kind::Sequences, Kind::Indexes] {
        let sql = list.query(Flavor::Mysql, version, 1_000, HeldTables::Asked).replace('?', "'culprit_smoke'");
        let ended = match control.query_iter(sql).await {
            Ok(rows) => rows.for_each_and_drop(|_| panic!("a row")).await,
            Err(error) => Err(error),
        };
        let warnings: Vec<(String, u16, String)> = control.query("SHOW WARNINGS").await.unwrap();
        println!("{version} ends {list:?} with {ended:?} and {warnings:?}");
        let is_an_error = matches!(&ended, Err(NativeError::Server(error)) if error.code == NOT_IN_TIME);
        let is_a_warning = ended.is_ok() && warnings.iter().any(|(_, code, _)| *code == NOT_IN_TIME);
        assert!(is_an_error || is_a_warning, "{version}: {ended:?} and {warnings:?}");
    }
    control.query_drop("SET SESSION max_execution_time=0").await.unwrap();
}

#[tokio::test]
#[ignore = "requires an owned server"]
async fn a_change_that_holds_many_tables_costs_a_list_only_those_and_no_time() {
    let fixture = OwnedServer::open();
    let mut control = in_the_database(&fixture).await;
    let (release, version) = Release::of(&mut control).await;
    let columns = "(id INT AUTO_INCREMENT PRIMARY KEY, amount INT, KEY by_amount (amount))";
    for number in 0..LOCKED {
        control.query_drop(format!("CREATE TABLE {} {columns}", locked(number))).await.unwrap();
    }
    control.query_drop(format!("CREATE TABLE nobody_has_it {columns}")).await.unwrap();
    // MySQL 8 has no next number for a table in which nobody has used one.
    control.query_drop("INSERT INTO nobody_has_it (amount) VALUES (1)").await.unwrap();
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
    if release == Release::Mysql8 {
        says_four_billion_rows_and_no_bytes(&mut control, &version).await;
    }
    if release == Release::Mysql57 {
        says_that_its_time_is_over(&mut control, &version).await;
    }

    control.query_drop(format!("KILL QUERY {renaming}")).await.unwrap();
    assert!(renames.await.unwrap().is_err(), "the change was stopped");
    forgotten.query_drop("ROLLBACK").await.unwrap();
    let after = listed(&fixture, &mut captures, SnapshotDataset::Tables).await;
    let names = (0..LOCKED).map(locked).chain(["nobody_has_it", "without_a_key", "z_in_use"].map(str::to_owned));
    control.query_drop(format!("DROP TABLE {}", names.collect::<Vec<_>>().join(", "))).await.unwrap();

    for (dataset, list) in &seen {
        let case = format!("{dataset:?} on {version}");
        if release == Release::Mysql57 {
            assert_eq!(list.rows, Vec::<String>::new(), "{case}");
            assert!(list.coverage.time_limit_ms.is_some(), "{case} says that it took too long: {:?}", list.coverage);
            continue;
        }
        assert!(list.has("nobody_has_it"), "{case} lost a table that nobody has locked");
        if (release, *dataset) == (Release::Mysql8, SnapshotDataset::Indexes) {
            assert_eq!((list.locked(), &list.coverage.unopened_tables), (LOCKED, &None), "{case}");
            continue;
        }
        let unopened = list.coverage.unopened_tables.as_ref();
        let unopened = unopened.unwrap_or_else(|| panic!("{case} names no table"));
        assert_eq!((list.locked(), unopened.count), (0, LOCKED as u64), "{case}: {unopened:?}");
        // The list of indexes can't tell a locked table from one that has none.
        if *dataset != SnapshotDataset::Indexes {
            assert_eq!(unopened.names, (0..LOCKED).map(locked).collect::<Vec<_>>(), "{case}");
        }
    }
    if release != Release::Mysql57 {
        let (_, tables) = &seen[0];
        assert!(tables.has("without_a_key"), "{version}: it has no key, and nobody has it locked");
    }
    let unopened = after.coverage.unopened_tables.as_ref();
    assert_eq!((after.locked(), unopened), (LOCKED, None), "{version}: nobody holds them any more");
}

/// MySQL 8 keeps the numbers of a table for a day once somebody has asked for them. An incident about a column that is almost
/// full can't wait for that.
#[tokio::test]
#[ignore = "requires an owned server"]
async fn the_next_number_is_that_of_now_although_somebody_asked_for_it_before() {
    let fixture = OwnedServer::open();
    let mut control = in_the_database(&fixture).await;
    let (_, version) = Release::of(&mut control).await;
    control.query_drop("CREATE TABLE counted (id INT AUTO_INCREMENT PRIMARY KEY, amount INT)").await.unwrap();
    control.query_drop("INSERT INTO counted VALUES (41, 1)").await.unwrap();
    let mut captures = OwnedCaptures::new().unwrap();
    for (id, next) in [(41, 42), (7_000, 7_001)] {
        control.query_drop(format!("REPLACE INTO counted VALUES ({id}, 1)")).await.unwrap();
        let asked = "SELECT AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_NAME='counted'";
        let _: Option<Option<u64>> = control.query_first(asked).await.unwrap();
        let list = listed(&fixture, &mut captures, SnapshotDataset::Sequences).await;
        let row = list.rows.iter().find(|row| row.contains("counted")).unwrap();
        assert!(row.contains(&format!("\"{next}\"")), "{version}: {next} and not {row}");
    }
    control.query_drop("DROP TABLE counted").await.unwrap();
}
