//! The tables of a schema that the server lists but couldn't open. MariaDB and MySQL 5.7 open each table for its row in the
//! catalog views, and MySQL 8 for its numbers. A list doesn't wait for one that another session holds.
use super::Statement;
use crate::{
    catalog::{HeldTables, MOST_WARNINGS, WARNINGS_SQL},
    reads::{
        Flavor, native,
        session::{FOUND_LOCKED, Rec},
    },
};
use culprit_model::{
    Result,
    coverage::{SourcePart, UnopenedTables},
};
use std::collections::BTreeSet;

/// Whether the server opens each table for its row in the catalog views. If it can't open one, it leaves out the row and only
/// warns. If its time is over by then, it does the same with all that are left, and its answer still ends like any other.
pub(super) fn only_warns(flavor: Flavor, version: &str) -> bool {
    !HeldTables::exist_on(flavor, version)
}

/// What such a server is asked right after a statement whose rows may be missing.
pub(super) fn warnings() -> Statement {
    Statement { sql: WARNINGS_SQL.into(), parameters: vec![], row_limit: MOST_WARNINGS, pause: Default::default() }
}

#[derive(Default)]
pub(super) struct Unopened {
    names: BTreeSet<String>,
    /// How many more there are, whose names nobody said.
    unnamed: u64,
}

impl Unopened {
    pub(super) fn name(&mut self, tables: impl IntoIterator<Item = String>) {
        self.names.extend(tables);
    }

    /// The server left out `count` of these tables and doesn't say which ones.
    pub(super) fn some_of(&mut self, count: u64, tables: Vec<String>) {
        if count >= tables.len() as u64 {
            self.name(tables);
        } else {
            self.unnamed += count;
        }
    }

    /// What the list lacks, together with `rest`.
    pub(super) fn part(&self, rest: Option<SourcePart>) -> Option<SourcePart> {
        let count = self.names.len() as u64 + self.unnamed;
        if count == 0 {
            return rest;
        }
        let tables = UnopenedTables::new(count, self.names.iter().cloned());
        Some(SourcePart::WithoutUnopened { tables, rest: rest.map(Box::new) })
    }
}

/// What the rows of `warnings` are about.
pub(super) fn codes(rows: &[Rec]) -> Result<Vec<u32>> {
    let code =
        |row: &Rec| u32::try_from(row.unsigned("Code")?.ok_or_else(native::invalid)?).map_err(|_| native::invalid());
    rows.iter().map(code).collect()
}

/// How many times the server found a table locked.
pub(super) fn found_locked(warnings: &[u32]) -> u64 {
    warnings.iter().filter(|&&code| code == FOUND_LOCKED).count() as u64
}
