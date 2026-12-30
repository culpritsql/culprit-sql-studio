//! The tables of a schema that the server lists but couldn't open. MariaDB opens each table for its row in the catalog views,
//! and MySQL 8 for its numbers. A list doesn't wait for one that another session holds.
use crate::reads::{native, session::Rec};
use culprit_model::{
    Result,
    coverage::{SourcePart, UnopenedTables},
};
use std::collections::BTreeSet;

/// `ER_LOCK_WAIT_TIMEOUT`. MariaDB warns with it about each table that it found locked.
const FOUND_LOCKED: u64 = 1205;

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

/// How many times the server found a table locked, as its warnings about the last statement say.
pub(super) fn found_locked(warnings: &[Rec]) -> Result<u64> {
    let mut found = 0;
    for warning in warnings {
        found += u64::from(warning.unsigned("Code")?.ok_or_else(native::invalid)? == FOUND_LOCKED);
    }
    Ok(found)
}
