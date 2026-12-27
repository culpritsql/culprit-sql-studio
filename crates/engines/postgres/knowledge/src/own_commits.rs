//! PostgreSQL's part of the report on commits: vacuums, index builds and copies that write to the log.

use crate::facts::PostgresFact;
use culprit_check_kit::own_commits::{CommitRow, CommitWords, OwnCommits};
use std::borrow::Cow;

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnCommits
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: Clone,
{
    fn commit_row(&self) -> Option<CommitRow<'_, Self>> {
        self.maintenance_point().map(|_| CommitRow::Own(Cow::Borrowed(self)))
    }

    fn commit_words(&self) -> Option<CommitWords> {
        self.maintenance_point().map(|_| crate::family::maintenance_commit_context().into())
    }
}

#[cfg(test)]
mod tests;
