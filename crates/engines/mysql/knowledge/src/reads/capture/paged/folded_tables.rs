//! The tables of a list that has them in lower case, while the catalog has them as somebody wrote them.
//!
//! Under the names of the list, the history would have the table `Stock` and, beside it, the counters of a table `stock`. So
//! the read asks for the names of the catalog once, before the list. A table that it can't find there is left out, and the
//! source says which one and why.
//!
//! The server could also join the names to its list. With 10,000 tables that took 10 to 69 s on MySQL 8.4 and on MariaDB 10.11
//! and 11.8, and the names alone take 9 to 19 ms.
use super::{Statement, table_list::names_of_tables};
use crate::{
    names::CountedTables,
    reads::{
        native,
        session::{Rec, ended_at_time_limit},
    },
};
use culprit_model::{
    ErrorCode, Result,
    coverage::{SourcePart, UnmatchedTables, UnreadAnswer},
    error_detail::CollectionStop,
};
use std::collections::BTreeSet;

pub(super) struct FoldedTables {
    /// The column of the list that names the table.
    column: &'static str,
    /// The database in the catalog.
    database: String,
    /// So many names are read.
    limit: usize,
    /// The names that have come.
    names: Vec<String>,
    /// Set once the names have ended.
    tables: Option<CountedTables>,
    /// Why the names aren't all there.
    unread: Option<UnreadAnswer>,
    unmatched: BTreeSet<String>,
}

impl FoldedTables {
    pub(super) fn new(column: &'static str, database: &str, limit: usize) -> Self {
        let (names, unmatched) = Default::default();
        Self { column, database: database.into(), limit, names, tables: None, unread: None, unmatched }
    }

    /// One more name than is read shows that there are more.
    pub(super) fn declared(limit: usize) -> String {
        names_of_tables("", limit + 1).sql
    }

    /// What the server is asked before the list itself.
    pub(super) fn statement(&self) -> Option<Statement> {
        self.tables.is_none().then(|| names_of_tables(&self.database, self.limit + 1))
    }

    /// Take these rows if they are the names.
    pub(super) fn takes(&mut self, rows: &[Rec]) -> Result<bool> {
        if self.tables.is_some() {
            return Ok(false);
        }
        for row in rows {
            self.names.push(native::text(row, "name")?);
        }
        Ok(true)
    }

    /// The server has sent the names, or has said why not. The list is still worth something without them, because it says
    /// what it has left out. Any other error has ended the session.
    pub(super) fn ended(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Err(error) if error.code == ErrorCode::PermissionDenied || ended_at_time_limit(&error) => {
                self.unread = Some(UnreadAnswer::because_of(&error));
            }
            result => result?,
        }
        if self.names.len() > self.limit {
            self.names.truncate(self.limit);
            self.unread = Some(UnreadAnswer::Stopped(CollectionStop::RowLimit));
        }
        self.tables = Some(CountedTables::folded(std::mem::take(&mut self.names).into_iter()));
        Ok(())
    }

    /// These rows of the list with the names of the catalog.
    pub(super) fn matched(&mut self, rows: Vec<Rec>) -> Result<Vec<Rec>> {
        let tables = self.tables.as_ref().ok_or_else(native::invalid)?;
        let mut matched = Vec::with_capacity(rows.len());
        for mut row in rows {
            let listed = native::text(&row, self.column)?;
            match tables.in_the_catalog(&listed) {
                Some(table) => {
                    row.replace(self.column, table.into())?;
                    matched.push(row);
                }
                None => {
                    self.unmatched.insert(listed);
                }
            }
        }
        Ok(matched)
    }

    /// What the list lacks, together with `rest`.
    pub(super) fn part(&self, rest: Option<SourcePart>) -> Option<SourcePart> {
        match UnmatchedTables::of(self.unmatched.iter().cloned(), self.unread.clone()) {
            Some(tables) => Some(SourcePart::WithoutUnmatched { tables: Box::new(tables), rest: rest.map(Box::new) }),
            None => rest,
        }
    }
}
