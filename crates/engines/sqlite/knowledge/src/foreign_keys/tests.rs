use super::*;
use crate::{
    reads::FOREIGN_KEY_CHECK,
    session::{FileSession, Session},
};
use culprit_model::{Counter, SourceOutcome, SourceState};

/// What SQLite answers for one table: the rows, or an error.
struct File(Vec<(&'static str, Result<Vec<NativeRow>>)>);

impl Session for File {
    fn query(&mut self, sql: &str, _: &[&str]) -> Result<Vec<NativeRow>> {
        panic!("only a bounded read may look at every row: {sql}")
    }
}

impl ScanSession for File {
    fn allow_whole_file(&mut self, _: u32) {
        panic!("the scan has allowed the time already, and this read shares it")
    }

    fn read_whole_file(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
        assert_eq!(sql, BROKEN_ROWS);
        let (table, answer) = self.0.remove(0);
        assert_eq!(parameters, [table]);
        answer
    }
}

impl FileSession for File {
    fn wal_bytes(&self) -> Result<Counter> {
        panic!("not a part of this read")
    }
}

fn key(table: &str, id: u32, columns: &[&str], parent: &str) -> ForeignKey {
    ForeignKey {
        name: foreign_key_name(table, id),
        schema: "main".into(),
        table: table.into(),
        columns: columns.iter().map(|column| (*column).into()).collect(),
        ref_schema: "main".into(),
        ref_table: parent.into(),
        ref_columns: vec!["id".into()],
        delete_rule: None,
    }
}

fn declared() -> Vec<ForeignKey> {
    vec![
        key("orders", 0, &["customer_id"], "customers"),
        key("orders", 1, &["shop_id", "shop_region"], "shops"),
        key("payments", 0, &["order_id"], "orders"),
    ]
}

fn rows(count: usize, id: &str) -> Vec<NativeRow> {
    (1..=count).map(|row| vec![Some(row.to_string()), Some(id.into())]).collect()
}

fn check(answers: Vec<(&'static str, Result<Vec<NativeRow>>)>) -> (Option<BrokenForeignKeys>, SourceOutcome) {
    let mut coverage = Coverage::default();
    let mut file = File(answers);
    let found = read(&mut file, Ok(500), &declared(), &mut coverage);
    assert!(file.0.is_empty(), "not asked: {:?}", file.0);
    (found, outcome(&coverage))
}

fn outcome(coverage: &Coverage) -> SourceOutcome {
    coverage.outcomes().into_iter().find(|outcome| outcome.source.as_str() == FOREIGN_KEY_CHECK).unwrap()
}

fn time_over() -> Error {
    Error::new(ErrorCode::Timeout, "interrupted")
}

#[test]
fn each_broken_key_says_which_rows_have_no_parent() {
    let mut answer = rows(2, "0");
    answer.extend(rows(1, "1"));
    let (found, read) = check(vec![("orders", Ok(answer)), ("payments", Ok(Vec::new()))]);
    let keys = found.unwrap().keys;
    assert_eq!(read.state, SourceState::Collected);
    assert_eq!(keys.len(), 2);
    assert_eq!((keys[0].columns.as_slice(), keys[0].parent.as_str()), (&["customer_id".to_owned()][..], "customers"));
    assert_eq!((keys[0].rows, keys[0].more, keys[0].row_ids.join(" ").as_str()), (2, false, "1 2"));
    assert_eq!((keys[1].columns.join(" ").as_str(), keys[1].parent.as_str()), ("shop_id shop_region", "shops"));
    assert_eq!(keys[1].rows, 1);
}

#[test]
fn what_the_scan_read_before_does_not_stand_for_this_read() {
    let mut coverage = Coverage::default();
    coverage.completed(&crate::reads::CATALOG_SOURCE, 1);
    let mut file = File(vec![("orders", Ok(rows(1, "0"))), ("payments", Ok(Vec::new()))]);
    assert!(read(&mut file, Ok(500), &declared(), &mut coverage).is_some());
    assert_eq!(outcome(&coverage).state, SourceState::Collected);
}

#[test]
fn a_file_without_such_rows_was_checked_and_holds_none() {
    let (found, read) = check(vec![("orders", Ok(Vec::new())), ("payments", Ok(Vec::new()))]);
    assert_eq!((found, read.state), (None, SourceState::Empty));
}

#[test]
fn the_read_ends_at_its_limit_and_then_says_that_there_can_be_more() {
    assert!(BROKEN_ROWS.ends_with(&format!(" LIMIT {ROWS_READ}")), "the statement and the reader have the same limit");
    for (count, more, named) in [(20, false, 20), (21, false, 20), (ROWS_READ - 1, false, 20), (ROWS_READ, true, 20)] {
        let (found, _) = check(vec![("orders", Ok(rows(count, "0"))), ("payments", Ok(Vec::new()))]);
        let key = &found.unwrap().keys[0];
        assert_eq!((key.rows as usize, key.more, key.row_ids.len()), (count, more, named));
    }
}

#[test]
fn a_table_without_row_ids_is_counted_all_the_same() {
    let (found, _) = check(vec![("orders", Ok(vec![vec![None, Some("0".into())]; 3])), ("payments", Ok(Vec::new()))]);
    let key = &found.unwrap().keys[0];
    assert_eq!((key.rows, key.row_ids.len()), (3, 0));
}

#[test]
fn a_table_that_sqlite_refuses_leaves_the_others_checked() {
    let refused = Error::new(ErrorCode::QueryFailed, "foreign key mismatch");
    let (found, read) = check(vec![("orders", Err(refused)), ("payments", Ok(rows(1, "0")))]);
    assert_eq!(found.unwrap().keys[0].table, "payments");
    assert_eq!(read.state, SourceState::Partial);
    let reason = read.reason_text().unwrap();
    assert!(reason.starts_with("SQLite couldn't check the foreign keys of orders:"), "{reason}");
    assert!(reason.ends_with("have no primary key or unique index."), "{reason}");
}

#[test]
fn a_key_that_the_catalog_did_not_list_is_no_proof() {
    let (found, read) = check(vec![("orders", Ok(rows(1, "7"))), ("payments", Ok(Vec::new()))]);
    assert_eq!((found, read.state), (None, SourceState::Partial));
}

#[test]
fn no_further_table_is_read_once_the_time_is_over() {
    let (found, read) = check(vec![("orders", Err(time_over()))]);
    assert_eq!((found, read.state), (None, SourceState::Partial));
    assert_eq!(
        read.reason_text().unwrap(),
        "The time for reading the file ran out after 0 of 2 tables with a foreign key."
    );
    let (found, read) = check(vec![("orders", Ok(rows(1, "0"))), ("payments", Err(time_over()))]);
    assert_eq!(found.unwrap().keys.len(), 1, "what was found before stays");
    assert!(read.reason_text().unwrap().contains("after 1 of 2 tables"));
}

#[test]
fn a_file_that_may_not_be_read_whole_is_not_checked_and_says_why() {
    let mut coverage = Coverage::default();
    let why = crate::file::full_file_budget_ms(true, Some(Counter::new(5_000_000_000)), crate::file::JournalMode::Wal);
    assert_eq!(read(&mut File(Vec::new()), why, &declared(), &mut coverage), None);
    let read_of_it = outcome(&coverage);
    assert_eq!(read_of_it.state, SourceState::Unavailable);
    assert_eq!(
        read_of_it.reason_text().unwrap(),
        "The rows weren't checked against the declared foreign keys: the file is 4.7 GB: Culprit doesn't read that much \
         of it to count."
    );

    let mut coverage = Coverage::default();
    assert_eq!(read(&mut File(Vec::new()), Ok(500), &[], &mut coverage), None);
    assert_eq!(outcome(&coverage).state, SourceState::NotApplicable, "no table declares a key");
}
