//! What still has an answer while the log of the database is full.
//!
//! Each table of the database that a statement reads needs statistics for its plan. If they are due, the server renews
//! them first and waits for more than a second for room in the log. A poll may take one second, so it had no answer
//! again and again, and no incident opened while the server was in trouble.
use super::{DECLARED, Selects};
use crate::capture_recipes::CaptureLimit;
use culprit_protocol::CollectionBudget;
use std::collections::BTreeSet;

/// These read tables too, but none whose statistics can be due in the database. The first two read `master`, which has a
/// log of its own. The third has a row for each file, and the statistics of so small a table are due after 500 changes.
const NEVER_DUE: [&str; 3] = ["databases", "database_recovery_status", "database_files"];

/// The views in a statement that need statistics of a table of the database. Most of the others show what the server keeps
/// in memory.
fn tables_of_the_database(statement: &str) -> BTreeSet<&str> {
    let names = statement.split("sys.").skip(1).map(|rest| {
        let ends = rest.find(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_').unwrap_or(rest.len());
        &rest[..ends]
    });
    names.filter(|name| !name.starts_with("dm_") && !NEVER_DUE.contains(name)).collect()
}

#[test]
fn a_poll_needs_no_table_of_the_database() {
    let polls = DECLARED.iter().filter(|read| matches!(read.selects, Selects::Activity));
    let mut asked = 0;
    for poll in polls {
        let (CaptureLimit::Source(bound) | CaptureLimit::List(bound) | CaptureLimit::Inclusive(bound)) = poll.limit;
        for statement in poll.sql.templates(&bound(&CollectionBudget::upper_limits())).unwrap() {
            assert_eq!(tables_of_the_database(&statement), BTreeSet::new(), "{}: {statement}", poll.id);
            asked += 1;
        }
    }
    assert!(asked > 1, "{asked}");
    let joined = "SELECT 1 FROM sys.dm_exec_requests r, sys.databases d, sys.database_files f, sys.all_columns c";
    assert_eq!(tables_of_the_database(joined), BTreeSet::from(["all_columns"]));
}
