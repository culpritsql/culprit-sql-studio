//! The SQL of a statement that an earlier read already brought back. The next incident with the same statement shows it at
//! once, while its own read is still on its way.
//!
//! The server has to give both statements the same name and the same hash. The name of a procedure's statement can stay the
//! same after somebody changed the procedure, and equal hashes only say that two statements are alike.
use super::taking_part::{SeenAt, rest_of_the_chain};
use culprit_model::{
    ActivityKey, Result, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    activity::{
        ActivityBlockingFocusResult, ActivityLock, ChainAnswer, NativeSessionDetails, RequestPoint, RequestWork,
    },
    blocking::{EarlierTexts, PollWatch},
    derived_diagnosis::participants::{DerivedEarlierText, DerivedParticipants},
};
use std::collections::BTreeSet;

/// An earlier read, when it was taken, and its receipt.
pub struct EarlierRead<'f, Row> {
    pub result: &'f ActivityBlockingFocusResult<Row>,
    pub read_at: &'f str,
    pub capture: &'f DiagnosticCaptureRef,
}

impl<'f, N: NativeSessionDetails, L> EarlierRead<'f, RequestPoint<N, L>> {
    pub(super) fn text_of(&self, row: &RequestPoint<N, L>) -> Option<&'f ChainAnswer> {
        let name = name_of(row)?;
        let mut same = self.result.asked().filter(|(asked, _)| name_of(asked) == Some(name));
        same.find_map(|(asked, _)| self.result.answer_about(asked).filter(|answer| answer.has_text()))
    }

    pub(super) fn receipt(&self) -> DerivedEarlierText {
        DerivedEarlierText { read_at: self.read_at.into(), capture: self.capture.clone() }
    }

    /// What the next polls have to know of this read. A server that has started again gives the same names to others.
    pub fn remember_in(&self, watch: &mut PollWatch) -> Result<()> {
        if self.result.focus.parent.source_scope_id != watch.scope_id {
            return Ok(());
        }
        let rows = self.result.asked().map(|(row, _)| row).filter(|row| self.text_of(row).is_some());
        let statements = rows.filter_map(name_of).map(Name::digest).collect::<Result<_>>()?;
        let read_at = UtcInstant::parse(self.read_at)?;
        watch.remember_texts(EarlierTexts { capture: self.capture.clone(), read_at, statements });
        Ok(())
    }
}

/// The earlier read that has the most texts of this chain. One incident refers to one of them.
pub fn earlier_texts<N: NativeSessionDetails + Clone, L: ActivityLock + Clone>(
    watch: &PollWatch,
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
) -> Result<Option<DiagnosticCaptureRef>> {
    if watch.texts.is_empty() {
        return Ok(None);
    }
    let others = rest_of_the_chain(seen, key);
    let own = seen.index.by_key().get(key).copied();
    let rows = own.into_iter().chain(others.iter().map(|member| &member.original));
    let wanted = rows.filter_map(name_of).map(Name::digest).collect::<Result<BTreeSet<_>>>()?;
    let known = |read: &EarlierTexts| read.statements.intersection(&wanted).count();
    let best = watch.texts.iter().filter(|read| known(read) > 0).max_by_key(|read| known(read));
    Ok(best.map(|read| read.capture.clone()))
}

/// Says where a text comes from that nobody read for this incident.
pub fn about_earlier_texts(taken: &DerivedParticipants) -> Option<Message> {
    let mut statements = taken.entries.iter().flat_map(|one| &one.statements);
    let read = statements.find_map(|statement| statement.statement().text_from.as_ref())?;
    let at = MessageValue::Timestamp(read.read_at.as_str().into());
    Some(message!("view.blocking.texts.earlier", at = at))
}

/// What the server calls the work of a request, exact enough to say that two of them ran the same.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Name<'r> {
    work: RequestWork<'r>,
    hash: Option<&'r str>,
}

/// `None` if the server didn't name the statement, or gave no hash that could show that it changed.
fn name_of<N, L>(row: &RequestPoint<N, L>) -> Option<Name<'_>> {
    let (work, hash) = (row.work(), row.query_hash.as_deref());
    let is_exact = match work {
        RequestWork::Statement(_) => hash.is_some(),
        RequestWork::Code(_) => true,
        RequestWork::Unnamed => false,
    };
    is_exact.then_some(Name { work, hash })
}

impl Name<'_> {
    fn digest(self) -> Result<String> {
        let (statement, code) = match self.work {
            RequestWork::Statement(statement) => (Some(statement), None),
            RequestWork::Code(code) => (None, Some(code)),
            RequestWork::Unnamed => (None, None),
        };
        culprit_protocol::capture_digest(&("statement-text-v1", statement, code, self.hash))
    }
}

#[cfg(test)]
mod tests;
