//! What the statement of a poll can do without, if the server refuses it.
//!
//! SQL Server refuses a whole statement for one part of it, and without its statement a poll shows nothing at all. So it is
//! asked again without that part. For an hour nobody asks for the part again, so a refusal costs one statement then and
//! none in the polls between.
use super::sql;
use crate::session::is_unknown_hint;
use culprit_model::{
    Error, ErrorCode,
    error::{ASKED_AGAIN_AFTER, SourceRefusal},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OptionalPart {
    /// It only saves memory.
    MemoryHint,
    /// Which transaction a session has open, since when, and how much log it has written.
    Transactions,
}

impl OptionalPart {
    pub const ALL: [Self; 2] = [Self::MemoryHint, Self::Transactions];

    /// Its text in a statement, and what stands there without it.
    fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::MemoryHint => (crate::activity::MEMORY_HINT, ""),
            Self::Transactions => (sql::TRANSACTIONS, sql::NO_TRANSACTIONS),
        }
    }

    fn is_in(self, sql: &str) -> bool {
        sql.contains(self.texts().0)
    }

    pub fn taken_out_of(self, sql: &str) -> String {
        let (part, instead) = self.texts();
        sql.replace(part, instead)
    }

    /// SQL Server has run nothing of a statement that it refuses for one of these reasons. After a timeout, a stop or any
    /// other error nobody asks again.
    fn is_refused_by(self, error: &Error) -> bool {
        match self {
            Self::MemoryHint => is_unknown_hint(error),
            Self::Transactions => error.code == ErrorCode::PermissionDenied,
        }
    }
}

/// Who asks. A poll asks once an hour again for what was refused. Everybody else leaves out what the last poll did,
/// because the limits of a follow-up have no room for a second try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asker {
    Poll,
    FollowUp,
}

/// What the server of one saved connection refused, and when. Every read of the connection uses the same one.
#[derive(Default)]
pub struct RefusedParts(Mutex<Known>);

#[derive(Default)]
struct Known {
    refused: BTreeMap<OptionalPart, Instant>,
    /// The server showed the login no session but its own, or nothing at all. If it shows the others now, somebody has
    /// granted a right.
    saw_nobody_else: bool,
}

impl RefusedParts {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn left_out_by(&self, asker: Asker, now: Instant) -> BTreeSet<OptionalPart> {
        let rests = |at: &Instant| asker == Asker::FollowUp || now.duration_since(*at) < ASKED_AGAIN_AFTER;
        self.known().refused.iter().filter(|(_, at)| rests(at)).map(|(part, _)| *part).collect()
    }
}

/// One statement on its way to an answer.
pub(super) struct Attempt<'a> {
    sql: &'a str,
    known: &'a RefusedParts,
    now: Instant,
    left_out: BTreeSet<OptionalPart>,
}

impl<'a> Attempt<'a> {
    pub fn new(sql: &'a str, known: &'a RefusedParts, asker: Asker, now: Instant) -> Self {
        let left_out = known.left_out_by(asker, now).into_iter().filter(|part| part.is_in(sql)).collect();
        Self { sql, known, now, left_out }
    }

    pub fn statement(&self) -> String {
        self.left_out.iter().fold(self.sql.to_owned(), |sql, part| part.taken_out_of(&sql))
    }

    /// Leaves out the part that the server refused. `false` if the error is about something else.
    pub fn leaves_out_what(&mut self, error: &Error) -> bool {
        let is_new = |part: &OptionalPart| part.is_in(self.sql) && !self.left_out.contains(part);
        let refused = OptionalPart::ALL.into_iter().find(|part| part.is_refused_by(error) && is_new(part));
        let mut known = self.known.known();
        let Some(part) = refused else {
            known.saw_nobody_else |= error.code == ErrorCode::PermissionDenied;
            return false;
        };
        known.refused.insert(part, self.now);
        self.left_out.insert(part)
    }

    /// The server has answered this statement. Returns why the answer has no transactions, if it has none.
    pub fn answered(self, sees_others: bool) -> Option<SourceRefusal> {
        let mut known = self.known.known();
        known.refused.retain(|part, _| self.left_out.contains(part) || !part.is_in(self.sql));
        if sees_others && known.saw_nobody_else {
            known.refused.remove(&OptionalPart::Transactions);
        }
        known.saw_nobody_else = !sees_others;
        let lacks_them = self.left_out.contains(&OptionalPart::Transactions);
        lacks_them.then(|| SourceRefusal::missing_right(crate::rights::SERVER_STATE))
    }
}

#[cfg(test)]
mod tests;
