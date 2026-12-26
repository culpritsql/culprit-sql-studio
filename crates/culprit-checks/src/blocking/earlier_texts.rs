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
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    activity::{
        ActivityLock, ChainAnswer, ChainMember, ChainRead, NativeSessionDetails, RequestPoint, WorkKind, WorkName,
        WorkText,
    },
    blocking::{EarlierTexts, PollWatch},
    derived_diagnosis::participants::{DerivedEarlierText, DerivedParticipants},
};
use std::collections::BTreeSet;

/// The text of the same statement in a read before this case, and where it stands.
pub(super) fn text_and_receipt<'f, N: NativeSessionDetails, L>(
    read: &ChainRead<'f, RequestPoint<N, L>>,
    row: &RequestPoint<N, L>,
) -> Option<(WorkText<'f>, DerivedEarlierText)> {
    let name = Name::of(row.work_name(), row.query_hash.as_deref())?;
    let mut answers = read.said.answers.iter().filter(|answer| answer.has_text());
    let answer = answers.find(|answer| Name::of_answer(answer).as_ref() == Some(&name))?;
    let receipt = DerivedEarlierText { read_at: read.read_at.into(), capture: read.capture.clone() };
    Some((WorkText::answered(answer), receipt))
}

/// What the next polls have to know of this read. A server that has started again gives the same names to others.
pub fn remember_texts<Row>(read: &ChainRead<'_, Row>, watch: &mut PollWatch) -> Result<()> {
    if read.focus.parent.source_scope_id != watch.scope_id {
        return Ok(());
    }
    let with_text = read.said.answers.iter().filter(|answer| answer.has_text());
    let statements = with_text.filter_map(Name::of_answer).map(Name::digest).collect::<Result<_>>()?;
    let read_at = UtcInstant::parse(read.read_at)?;
    watch.remember_texts(EarlierTexts { capture: read.capture.clone(), read_at, statements });
    Ok(())
}

/// Within this time, the same name still stands for the same text, even if somebody just changed the procedure.
const TEXTS_ARE_CURRENT_SECONDS: i64 = 60;

/// The read before an incident that it refers to.
#[derive(Debug, PartialEq, Eq)]
pub struct Earlier {
    pub capture: DiagnosticCaptureRef,
    /// It was moments ago, and it has the text of everybody whom a question would name.
    pub has_every_text: bool,
}

/// The earlier read that has the most texts of this chain, or of those who wait for `resource`. One incident refers to one
/// of them.
pub fn earlier_texts<N: NativeSessionDetails + Clone, L: ActivityLock + Clone>(
    watch: &PollWatch,
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
    resource: Option<&ObservedWaitResource>,
) -> Result<Option<Earlier>> {
    if watch.texts.is_empty() {
        return Ok(None);
    }
    let others = rest_of_the_chain(seen, key, resource);
    let own = seen.index.by_key().get(key).map(|row| ChainMember::of(row));
    let asked = own.iter().chain(&others.members);
    let names: Vec<_> = asked.map(|one| Name::of(one.work_name(), one.query_hash.as_deref())).collect();
    let everybody_has_a_name = names.iter().all(Option::is_some);
    let wanted = names.into_iter().flatten().map(Name::digest).collect::<Result<BTreeSet<_>>>()?;
    let known = |read: &EarlierTexts| read.statements.intersection(&wanted).count();
    let best = watch.texts.iter().filter(|read| known(read) > 0).max_by_key(|read| known(read));
    let Some(best) = best else { return Ok(None) };
    let age = UtcInstant::parse(seen.at)?.datetime() - best.read_at.datetime();
    let has_every_text =
        everybody_has_a_name && known(best) == wanted.len() && age.num_seconds() < TEXTS_ARE_CURRENT_SECONDS;
    Ok(Some(Earlier { capture: best.capture.clone(), has_every_text }))
}

/// Says where a text comes from that nobody read for this incident.
pub fn about_earlier_texts(taken: &DerivedParticipants) -> Option<Message> {
    let mut statements = taken.entries.iter().flat_map(|one| &one.statements);
    let read = statements.find_map(|statement| statement.statement().text_from.as_ref())?;
    let at = MessageValue::Timestamp(read.read_at.as_str().into());
    Some(message!("view.blocking.texts.earlier", at = at))
}

/// What the server calls the work of a request, exact enough to say that two of them ran the same.
#[derive(PartialEq, Eq)]
struct Name<'r> {
    work: WorkName,
    hash: Option<&'r str>,
}

impl<'r> Name<'r> {
    /// `None` if the server didn't name the statement, or gave no hash that could show that it changed.
    fn of(work: Option<WorkName>, hash: Option<&'r str>) -> Option<Self> {
        let work = work?;
        let is_exact = match work.kind {
            WorkKind::Statement => hash.is_some(),
            WorkKind::Code => true,
            WorkKind::LastRequest => false,
        };
        is_exact.then_some(Self { work, hash })
    }

    fn of_answer(answer: &'r ChainAnswer) -> Option<Self> {
        Self::of(answer.ran.clone(), answer.query_hash.as_deref())
    }

    fn digest(self) -> Result<String> {
        culprit_protocol::capture_digest(&("statement-text-v2", &self.work, self.hash))
    }
}

#[cfg(test)]
mod tests;
