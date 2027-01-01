//! Here the trials have given SQL Server, SQLite and ClickHouse a finding with a read of its own. So the test of Workspace has
//! one to look for, live and in a saved capture, also while no check of the product needs such a read.

#[path = "../../culprit-workspace/tests/checked_reads.rs"]
mod checked_reads;

/// A new one must not be forgotten here, because the test of Workspace has nothing to say about an engine without one.
#[test]
fn every_engine_of_that_test_has_such_a_read() {
    let of_clickhouse = culprit_clickhouse_knowledge::reads::SAVED_READS.iter().filter_map(|read| read.checked);
    assert!(of_clickhouse.map(|rows| rows.source().name).any(|name| name == "system.detached_parts.broken"));
    assert!(!culprit_mssql::reads::Example::all().is_empty());
    assert!(culprit_sqlite_knowledge::reads::READS.iter().any(|read| read.checked.is_some()));
}
