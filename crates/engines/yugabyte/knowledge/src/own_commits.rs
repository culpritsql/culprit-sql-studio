//! YugabyteDB's part of the report on commits: index builds that write to the log.

use crate::evidence::YugabyteFact;
use culprit_check_kit::own_commits::{CommitRow, CommitWords, OwnCommits};
use std::borrow::Cow;

impl<Read: Clone> OwnCommits for YugabyteFact<Read> {
    fn commit_row(&self) -> Option<CommitRow<'_, Self>> {
        self.maintenance_point().map(|_| CommitRow::Own(Cow::Borrowed(self)))
    }

    fn commit_words(&self) -> Option<CommitWords> {
        self.maintenance_point().map(|_| crate::family::maintenance_commit_context().into())
    }
}

#[cfg(test)]
mod tests;
