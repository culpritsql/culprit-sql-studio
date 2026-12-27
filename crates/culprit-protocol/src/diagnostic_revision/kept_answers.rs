//! The follow-ups whose answers a case keeps. When a later one asks, some of the sessions are gone and others run something
//! else, so what an earlier one said has to stay.
use crate::DiagnosticCaptureRef;
use crate::activity::{
    ActivityLock, ActivityWaitOwner, ChainAnswer, ChainRead, MAX_CHAIN_MEMBERS, NativeSessionDetails, RequestCode,
    RequestPoint, WorkText,
};
use culprit_model::{NativeActivityIdentity, OriginalDigest, plan::DefinitionPayload, request_code::CodeContent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// Each of them stays in the collector's store as long as the case.
pub const MAX_KEPT_ANSWERS: usize = 4;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum AnsweredPart {
    /// The SQL of a statement or of a whole batch.
    Text,
    /// The name of the procedure that ran.
    ModuleName,
    /// Which of its statements took the lock.
    LockTaker,
    /// How it held the lock.
    HeldLock,
    /// What the lock that it waited for is on.
    ObjectName,
}

/// What a follow-up was the first to say of one session.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct AnsweredSession {
    pub session: NativeActivityIdentity,
    pub parts: BTreeSet<AnsweredPart>,
    /// Exact work for which a retained answer supplied SQL, if the original named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub text_key: Option<OriginalDigest>,
}

/// A follow-up that said something no earlier one of this case had said.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct KeptAnswer {
    pub capture: DiagnosticCaptureRef,
    pub adds: Vec<AnsweredSession>,
    /// It was the first with the text of a session that was in the way.
    pub has_text_of_a_blocker: bool,
}

/// What one follow-up says, before the case decides whether it keeps it.
#[derive(Clone, Debug, PartialEq)]
pub struct NewAnswer {
    capture: DiagnosticCaptureRef,
    says: Vec<AnsweredSession>,
    in_the_way: BTreeSet<NativeActivityIdentity>,
}

impl NewAnswer {
    /// The rows of a read show the texts of those who still took part, and its answers say the rest.
    pub fn of<N: NativeSessionDetails, L: ActivityLock>(read: &ChainRead<'_, RequestPoint<N, L>>) -> Self {
        let mut new = Self { capture: read.capture.clone(), says: Vec::new(), in_the_way: in_the_way(read) };
        for answer in &read.said.answers {
            new.say(&answer.key.session, parts_of(answer), answer.saved_text_key());
        }
        let is_blocker = |row: &&RequestPoint<N, L>| new.in_the_way.contains(&row.key.session);
        let (mut rows, others): (Vec<_>, Vec<_>) = read.rows.iter().copied().partition(is_blocker);
        rows.extend(others);
        for row in rows {
            new.say(&row.key.session, texts_in(WorkText::shown(row)), None);
        }
        new
    }

    /// One question names only so many sessions, so nobody beyond them is remembered either.
    fn say(
        &mut self,
        session: &NativeActivityIdentity,
        parts: BTreeSet<AnsweredPart>,
        text_key: Option<OriginalDigest>,
    ) {
        match self.says.iter().position(|one| one.session == *session) {
            _ if parts.is_empty() => {}
            Some(known) => self.says[known].parts.extend(parts),
            None if self.says.len() < MAX_CHAIN_MEMBERS => {
                self.says.push(AnsweredSession { session: session.clone(), parts, text_key });
            }
            None => {}
        }
    }

    /// The same session can run something else by now. Its first text belongs to the wait, so another one isn't new.
    fn after(mut self, kept: &[KeptAnswer]) -> Option<KeptAnswer> {
        for known in kept.iter().flat_map(|answer| &answer.adds) {
            if let Some(says) = self.says.iter_mut().find(|says| says.session == known.session) {
                says.parts.retain(|part| !known.parts.contains(part));
                if !says.parts.contains(&AnsweredPart::Text) {
                    says.text_key = None;
                }
            }
        }
        self.says.retain(|one| !one.parts.is_empty());
        let Self { capture, says: adds, in_the_way } = self;
        let mut with_text = adds.iter().filter(|one| one.parts.contains(&AnsweredPart::Text));
        let has_text_of_a_blocker = with_text.any(|one| in_the_way.contains(&one.session));
        (!adds.is_empty()).then_some(KeptAnswer { capture, adds, has_text_of_a_blocker })
    }
}

fn parts_of(answer: &ChainAnswer) -> BTreeSet<AnsweredPart> {
    let others = [
        (answer.names_lock_taker(), AnsweredPart::LockTaker),
        (answer.held.is_some(), AnsweredPart::HeldLock),
        (answer.waited_for.is_some(), AnsweredPart::ObjectName),
    ];
    texts_in(WorkText::answered(answer))
        .into_iter()
        .chain(others.into_iter().filter(|(is_there, _)| *is_there).map(|(_, part)| part))
        .collect()
}

fn texts_in(work: WorkText<'_>) -> BTreeSet<AnsweredPart> {
    let batch = work.code.and_then(RequestCode::batch).is_some_and(DefinitionPayload::is_available);
    let name = work.code.is_some_and(|code| code.is_known() && matches!(code.content, CodeContent::Module { .. }));
    let parts = [(work.statement.is_available() || batch, AnsweredPart::Text), (name, AnsweredPart::ModuleName)];
    parts.into_iter().filter(|(is_there, _)| *is_there).map(|(_, part)| part).collect()
}

/// The sessions that the request itself waited for, and those at the end of its chain.
fn in_the_way<N: NativeSessionDetails, L: ActivityLock>(
    read: &ChainRead<'_, RequestPoint<N, L>>,
) -> BTreeSet<NativeActivityIdentity> {
    let owners = |row: &RequestPoint<N, L>| {
        let owners = row.wait.iter().flat_map(|wait| &wait.owners);
        owners.filter_map(ActivityWaitOwner::session).collect::<Vec<_>>()
    };
    let is_the_end = |session: &NativeActivityIdentity| {
        !read.rows.iter().any(|row| row.key.session == *session && !owners(row).is_empty())
    };
    let ends = read.rows.iter().flat_map(|row| owners(row)).filter(|session| is_the_end(session));
    // Who took the lock is asked only for the end of a chain.
    let asked = read.said.answers.iter().filter(|answer| answer.lock.is_some() || answer.held.is_some());
    let direct = owners(&read.focus.original);
    direct.into_iter().chain(ends).chain(asked.map(|answer| answer.key.session.clone())).collect()
}

/// The case keeps an answer only for what is new in it. If there are too many, those with the text of a blocker stay.
pub(super) fn keep(kept: &mut Vec<KeptAnswer>, answer: NewAnswer) {
    let Some(answer) = answer.after(kept) else { return };
    if kept.len() >= MAX_KEPT_ANSWERS {
        let place = kept.iter().rposition(|known| !known.has_text_of_a_blocker);
        let Some(place) = place.filter(|_| answer.has_text_of_a_blocker) else { return };
        kept.remove(place);
    }
    kept.push(answer);
}

pub(super) fn are_valid(kept: &[KeptAnswer]) -> bool {
    kept.len() <= MAX_KEPT_ANSWERS
        && kept.iter().enumerate().all(|(at, one)| {
            one.capture.is_valid()
                && kept.iter().take(at).all(|earlier| earlier.capture != one.capture)
                && (1..=MAX_CHAIN_MEMBERS).contains(&one.adds.len())
                && one.adds.iter().all(|says| {
                    says.session.is_valid()
                        && !says.parts.is_empty()
                        && says
                            .text_key
                            .as_ref()
                            .is_none_or(|key| says.parts.contains(&AnsweredPart::Text) && key.is_valid())
                })
        })
}

/// A later revision keeps every answer. Only one without the text of a blocker gives its place to one that has it, once
/// there are as many as a case can keep.
pub(super) fn follow(before: &[KeptAnswer], after: &[KeptAnswer]) -> bool {
    if after.starts_with(before) {
        return true;
    }
    let mut lost = before.iter().filter(|one| !after.contains(one));
    let (Some(lost), None) = (lost.next(), lost.next()) else { return false };
    let stays = before.iter().filter(|one| *one != lost).collect::<Vec<_>>();
    let is_full = before.len() == MAX_KEPT_ANSWERS && after.len() == MAX_KEPT_ANSWERS;
    is_full
        && !lost.has_text_of_a_blocker
        && after.last().is_some_and(|new| new.has_text_of_a_blocker)
        && after.iter().take(stays.len()).eq(stays)
}

#[cfg(test)]
pub(super) mod tests;
