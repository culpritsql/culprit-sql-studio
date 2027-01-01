//! Here the trials have given SQL Server and SQLite a finding with a read of its own. So the test of Workspace has one to look
//! for, live and in a saved capture, also while no check of the product needs such a read.

#[path = "../../culprit-workspace/tests/checked_reads.rs"]
mod checked_reads;

#[test]
fn both_engines_have_such_a_read() {
    assert!(!culprit_mssql::reads::Example::all().is_empty());
    assert!(culprit_sqlite_knowledge::reads::READS.iter().any(|read| read.checked.is_some()));
}
