//! What the follow-ups of one case said about the sessions of its chain, the earliest first.
//!
//! Each of them looked at another moment. So an answer stays with the read that gave it, and two of them never become one:
//! who took a lock is proven only for the moment of the read that saw it.
use super::{
    ActivityRequestFocus, AnswerPart, ChainAnswer, ChainAnswers, HeldLock, LockedObject, MissingPart, NameLookup,
    NativeSessionDetails, PreviousRequest, RequestCode, RequestPoint, WorkKind, WorkName,
};
use crate::DiagnosticCaptureRef;
use culprit_model::{
    ActivityKey, NativeActivityIdentity, plan::DefinitionPayload, wait_resources::ObservedWaitResource,
};

/// One follow-up, when it was taken, and its receipt.
pub struct ChainRead<'f, Row> {
    pub said: &'f ChainAnswers,
    /// The request that the question was about.
    pub focus: &'f ActivityRequestFocus<Row>,
    /// It found the request still waiting, so it could list who waits for whom.
    pub saw_the_chain: bool,
    /// Those who still took part. Their texts stand here and not in the answers.
    pub rows: Vec<&'f Row>,
    pub read_at: &'f str,
    pub capture: &'f DiagnosticCaptureRef,
}

/// Where several of them have an answer, the earliest counts. It was the closest to the wait.
pub struct ChainReads<'f, Row>(&'f [ChainRead<'f, Row>]);

impl<Row> Clone for ChainReads<'_, Row> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Row> Copy for ChainReads<'_, Row> {}

impl<Row> Default for ChainReads<'_, Row> {
    fn default() -> Self {
        Self(&[])
    }
}

impl<'f, Row> From<&'f [ChainRead<'f, Row>]> for ChainReads<'f, Row> {
    fn from(reads: &'f [ChainRead<'f, Row>]) -> Self {
        Self(reads)
    }
}

/// What one read shows of the work that a row of a poll names.
#[derive(Clone, Copy)]
pub struct WorkText<'f> {
    pub statement: &'f DefinitionPayload,
    pub code: Option<&'f RequestCode>,
}

impl<'f> WorkText<'f> {
    pub fn answered(answer: &'f ChainAnswer) -> Self {
        Self { statement: &answer.statement, code: answer.code.as_ref() }
    }

    pub(crate) fn shown<N, L>(row: &'f RequestPoint<N, L>) -> Self {
        let ended = match &row.previous {
            Some(PreviousRequest::Code { code }) => Some(code),
            Some(PreviousRequest::Statement { .. }) | None => None,
        };
        Self { statement: &row.statement, code: if row.idle { ended } else { row.code.as_ref() } }
    }

    /// The SQL of the statement or of the whole batch, or the name of the procedure.
    pub fn is_known(&self) -> bool {
        self.statement.is_available() || self.code.is_some_and(RequestCode::is_known)
    }
}

impl<Row> ChainRead<'_, Row> {
    /// Whether it asked for this part and got something.
    fn brought(&self, part: AnswerPart) -> bool {
        let says = |has: fn(&ChainAnswer) -> bool| self.said.answers.iter().any(has);
        !self.said.missing.iter().any(|missing| missing.part == part)
            && match part {
                AnswerPart::Locks => self.saw_the_chain,
                AnswerPart::Statements => says(|answer| WorkText::answered(answer).is_known()),
                AnswerPart::LockTaker => says(|answer| answer.lock.is_some()),
                AnswerPart::ObjectName => says(|answer| answer.waited_for.is_some()),
                // They stand in the row of the session, and no answer about a chain has them.
                AnswerPart::Progress | AnswerPart::TransactionName | AnswerPart::Transactions => false,
            }
    }
}

/// A stored procedure can change without moving a statement. Its location alone cannot establish
/// that a follow-up observed the same SQL. Keep the query hash with that location whenever reported.
struct RecordedWork<'a> {
    key: &'a ActivityKey,
    name: WorkName,
    query_hash: Option<&'a str>,
}

impl<'a> RecordedWork<'a> {
    fn of<N: NativeSessionDetails, L>(row: &'a RequestPoint<N, L>) -> Option<Self> {
        Some(Self { key: &row.key, name: row.work_name()?, query_hash: row.query_hash.as_deref() })
    }

    fn allows_shared_text(&self) -> bool {
        self.name.kind != WorkKind::LastRequest
    }

    fn matches(&self, name: Option<&WorkName>, query_hash: Option<&str>) -> bool {
        name == Some(&self.name) && query_hash == self.query_hash
    }

    fn answered_by(&self, answer: &ChainAnswer) -> bool {
        self.matches(answer.ran.as_ref(), answer.query_hash.as_deref())
    }

    fn own_answer(&self, answer: &ChainAnswer) -> bool {
        *self.key == answer.key && self.answered_by(answer)
    }
}

impl<'f, N: NativeSessionDetails, L> ChainRead<'f, RequestPoint<N, L>> {
    /// The answer about this row of a poll. The same session can have run something else in another poll.
    fn answer_about(&self, row: &RequestPoint<N, L>) -> Option<&'f ChainAnswer> {
        let work = RecordedWork::of(row)?;
        self.said.answers.iter().find(|answer| work.own_answer(answer))
    }

    /// Sessions may share a statement text only when the recorded versions agree.
    pub fn text_of(&self, row: &RequestPoint<N, L>) -> Option<WorkText<'f>> {
        let work = RecordedWork::of(row)?;
        let is_shared = work.allows_shared_text();
        let answers = self.said.answers.iter().filter(|answer| work.answered_by(answer));
        let answers = answers.map(|answer| (answer.key == row.key, WorkText::answered(answer)));
        let rows = self.rows.iter().filter(|seen| work.matches(seen.work_name().as_ref(), seen.query_hash.as_deref()));
        let rows = rows.map(|seen| (seen.key == row.key, WorkText::shown(seen)));
        let same = answers.chain(rows).filter(|(is_own, _)| *is_own || is_shared);
        same.min_by_key(|(is_own, text)| (!text.is_known(), !is_own)).map(|(_, text)| text)
    }
}

impl<'f, N: NativeSessionDetails, L> ChainReads<'f, RequestPoint<N, L>> {
    /// What each read shows of the work of this row, the earliest first.
    pub fn texts_of(self, row: &RequestPoint<N, L>) -> impl Iterator<Item = WorkText<'f>> {
        self.0.iter().filter_map(|read| read.text_of(row))
    }

    /// The text that belongs to this row, and the read that it comes from.
    pub fn first_text_of(
        self,
        row: &RequestPoint<N, L>,
    ) -> Option<(WorkText<'f>, &'f ChainRead<'f, RequestPoint<N, L>>)> {
        self.0.iter().find_map(|read| Some((read.text_of(row).filter(WorkText::is_known)?, read)))
    }

    /// The answer that says who took the lock of this row, or at least why nobody knows, and the one read that shows it.
    pub fn lock_of(self, row: &RequestPoint<N, L>) -> Option<(&'f ChainAnswer, &'f ChainRead<'f, RequestPoint<N, L>>)> {
        let answers = self.0.iter().filter_map(|read| Some((read.answer_about(row)?, read)));
        answers.filter(|(answer, _)| answer.lock.is_some()).min_by_key(|(answer, _)| !answer.names_lock_taker())
    }

    /// How this row held the lock that others waited for.
    pub fn held_by(self, row: &RequestPoint<N, L>, resource: &ObservedWaitResource) -> Option<&'f HeldLock> {
        let answers = self.0.iter().filter_map(|read| read.answer_about(row));
        answers.filter_map(|answer| answer.held.as_ref()).find(|held| held.mode.is_some() && held.resource == *resource)
    }
}

impl<'f, Row> ChainReads<'f, Row> {
    fn answers(self) -> impl Iterator<Item = &'f ChainAnswer> {
        self.0.iter().flat_map(|read| &read.said.answers)
    }

    /// How many others the last question had no room for.
    pub fn left_out(self) -> u32 {
        self.0.last().map_or(0, |read| read.said.left_out)
    }

    /// The parts that no read brought, each with the reason that the latest of them gave.
    pub fn missing(self) -> Vec<&'f MissingPart> {
        let mut missing: Vec<&'f MissingPart> = Vec::new();
        for part in self.0.iter().flat_map(|read| &read.said.missing) {
            missing.retain(|known| known.part != part.part);
            missing.push(part);
        }
        missing.retain(|one| !self.0.iter().any(|read| read.brought(one.part)));
        missing
    }

    /// The name of what somebody in the question waited for. Everybody who waits for the same thing gets it from there.
    pub fn object_behind(self, resource: &ObservedWaitResource) -> Option<&'f LockedObject> {
        self.answers().filter_map(|answer| answer.waited_for.as_ref()).find(|object| object.resource == *resource)
    }

    /// How a person finds the name of what this session waited for, if no read brought it. One is enough for a chain: the
    /// first in it is the one that the case is about.
    pub fn unnamed_object(self) -> Option<(&'f NativeActivityIdentity, &'f NameLookup)> {
        let is_named = |about: &ChainAnswer| {
            self.answers().any(|answer| answer.key.session == about.key.session && answer.waited_for.is_some())
        };
        let mut unnamed = self.answers().filter(|answer| answer.object_lookup.is_some() && !is_named(answer));
        unnamed.find_map(|answer| Some((&answer.key.session, answer.object_lookup.as_ref()?)))
    }

    /// Whether one of those who had this lock changed the object itself. `None` if nobody listed the locks.
    pub fn is_being_changed(self, resource: &ObservedWaitResource) -> Option<bool> {
        self.0.iter().find_map(|read| {
            let held = read.said.answers.iter().filter_map(|answer| answer.held.as_ref());
            let modes = held.filter(|held| held.resource == *resource).filter_map(|held| held.mode.as_ref());
            modes.map(|mode| mode.changes_object).reduce(|one, other| one || other)
        })
    }

    /// Whether somebody is shown to have taken this lock.
    pub fn names_taker_of(self, resource: &ObservedWaitResource) -> bool {
        let mut taken = self.answers().filter(|answer| answer.names_lock_taker());
        taken.any(|answer| answer.held.as_ref().is_some_and(|held| held.resource == *resource))
    }
}

#[cfg(test)]
mod tests;
