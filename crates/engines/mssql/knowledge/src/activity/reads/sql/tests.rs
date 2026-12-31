use super::*;
use crate::{capture_recipes::DECLARED as READS, catalog::reads::index_operations};
use culprit_protocol::CollectionBudget;

/// What makes SQL Server write into tempdb: a table, xml, and whatever has to see all rows before the first one goes on.
const NEEDS_TEMPDB: [&str; 8] = [" table(", "xml", "INSERT ", "ORDER BY", "GROUP BY", "DISTINCT", "OVER(", "HASH JOIN"];

/// The statements of a read that it sends whether it finds a page of tempdb or not.
fn sent(id: &str) -> Vec<String> {
    let read = READS.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("{id} isn't declared"));
    let mut statements = read.sql.templates(&CollectionBudget::default()).unwrap();
    // A read of a database in Azure begins with a look at its load, which sorts the few rows of the last hour in memory.
    statements.retain(|sql| *sql != crate::resources::reads::sql::DATABASE.latest());
    // This one asks which columns there are, before a question about the index of a page.
    statements.retain(|sql| *sql != index_operations::Layout::inventory_sql());
    assert!(!statements.is_empty());
    statements
}

#[test]
fn a_question_about_pages_of_tempdb_takes_none_itself() {
    for id in WITHOUT_TEMPDB {
        for sql in sent(id) {
            for part in NEEDS_TEMPDB {
                assert!(!sql.contains(part), "{id} has {part:?}: {sql}");
            }
        }
    }
}

/// SQL Server keeps rows for a second look without being asked, unless the statement forbids it.
#[test]
fn every_statement_of_such_a_question_forbids_spools() {
    for id in WITHOUT_TEMPDB {
        let sent = sent(id);
        let (forbids, others): (Vec<_>, Vec<_>) = sent.iter().partition(|sql| sql.contains(NO_SPOOLS));
        assert!(!forbids.is_empty(), "{id}");
        // A single view of the server gives nothing to keep.
        let others: Vec<_> = others.iter().filter(|sql| sql.contains(" JOIN ")).collect();
        assert!(others.is_empty(), "{id} says nothing about spools: {others:?}");
    }
}
