//! How the entries of `pg_stat_statements` are told apart, and how many of them a read lists.
//!
//! Each of its rows has its own clock, a few microseconds after the one before. But the server hands out the first one only
//! after it has read all of them.
use crate::statement_selection::Work;
use culprit_check_kit::statement_changes::{self, CountedStatements, ListLimits, OTHER_WORK};
use culprit_model::{NativeQueryIdentity, Result, runtime_measurement::StatementCounter};
use culprit_protocol::CollectionStop;
use std::time::Duration;

/// How many statements a read lists between two full ones. Measured on PostgreSQL 18.6 with 5,000 statements and a read
/// every five minutes: at 5, 50 and 500 calls a second, 548, 2,434 and 4,898 statements had run between two reads. The
/// 600 that did most took 100%, 86% and 77% of the time of all.
const MAX_CHANGED: usize = 600;
/// Each kind of work besides time brings its own first ones, so a statement that only reads or writes a lot is listed too.
const PLACES_OF_OTHER_WORK: usize = 20;
const PLACES_BY_TIME: usize = MAX_CHANGED - OTHER_WORK * PLACES_OF_OTHER_WORK;
const LIMITS: ListLimits = ListLimits {
    places: &[PLACES_BY_TIME, PLACES_OF_OTHER_WORK, PLACES_OF_OTHER_WORK, PLACES_OF_OTHER_WORK, PLACES_OF_OTHER_WORK],
    // In between a capture alone doesn't show the statements that didn't run. The measured servers need 83 to 87 MB a day
    // for their captures this way, before compression, and 100 to 103 MB with a full read every hour.
    every_statement_after: Duration::from_secs(2 * 60 * 60),
    // A full table of 5,000 statements with 40 counters takes less than 4 MB.
    remembered_bytes: 8 * 1024 * 1024,
};

/// How many statements of a read come with their SQL, if a session has shown it. A finding is about one of the first by
/// time. Each read of the counters is analyzed alone, so each one has their texts.
const LEADING: &[usize] = &[20, 5, 5, 5, 5];

/// What one read of the statement counters leaves for the next one.
pub type StatementMemory = statement_changes::StatementMemory<Entry>;
pub type StatementRead = statement_changes::StatementRead<Work>;

/// The entry of one statement. Its database is the one of the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Entry {
    query: i64,
    user: u32,
    top_level: Option<bool>,
}

impl CountedStatements for Work {
    type Entry = Entry;
    /// The query ID, whoever ran it and whoever called it.
    type Statement = i64;

    fn entry(identity: &NativeQueryIdentity) -> Result<Entry> {
        let invalid = || CollectionStop::InvalidPage.error();
        let top_level = identity.qualifiers.get("toplevel").map(|text| text.parse().map_err(|_| invalid()));
        Ok(Entry {
            query: identity.query_id.parse().map_err(|_| invalid())?,
            user: identity.qualifiers.get("userid").and_then(|user| user.parse().ok()).ok_or_else(invalid)?,
            top_level: top_level.transpose()?,
        })
    }

    fn statement(entry: Entry) -> i64 {
        entry.query
    }

    fn is_nested(identity: &NativeQueryIdentity) -> bool {
        identity.qualifiers.get("toplevel").is_some_and(|top_level| top_level == "false")
    }

    fn work(&self, totals: &[StatementCounter]) -> Vec<f64> {
        self.of(totals).into()
    }

    fn limits(&self) -> ListLimits {
        LIMITS
    }

    fn leading_places(&self) -> &'static [usize] {
        LEADING
    }
}

#[cfg(test)]
mod tests;
