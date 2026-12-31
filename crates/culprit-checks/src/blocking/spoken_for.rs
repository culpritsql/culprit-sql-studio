//! One wait has one case. A server can also show a wait for a lock in its samples of what sessions did, without a word
//! about the lock. The case of the polls names who holds it, so it speaks for this request, and the samples open no other.
use culprit_model::{
    ActivityKey, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    activity::{ActivityPoint, CountedWaiters},
    blocking::{CaseLink, KnownBy, MAX_SPOKEN_FOR, PollWatch, SampledWait, SpokenFor},
};
use std::collections::{BTreeMap, BTreeSet};

/// Samples are read every few minutes, each time those since the last read, and a read can come late.
const ASKED_FOR_MINUTES: i64 = 15;

/// The case of a lock, and whom this poll saw wait for it.
pub struct LockCase<'a, Row> {
    pub id: String,
    pub first_seen_at: UtcInstant,
    /// Those that the poll names, whoever waited longest first.
    pub waiting: Vec<&'a Row>,
    pub counted: Option<CountedWaiters>,
}

impl<Row> LockCase<'_, Row> {
    fn link(&self, known_by: KnownBy) -> CaseLink {
        CaseLink { id: self.id.clone(), first_seen_at: self.first_seen_at.clone(), known_by }
    }

    fn unnamed(&self) -> usize {
        let counted = self.counted.map_or(0, |waiters| waiters.at_least as usize);
        counted.saturating_sub(self.waiting.len())
    }
}

/// What a poll at `at` keeps of those before it.
pub(super) fn still_asked_for(known: &[SpokenFor], at: &UtcInstant) -> Vec<SpokenFor> {
    let is_recent = |one: &&SpokenFor| (at.datetime() - one.until.datetime()).num_minutes() < ASKED_FOR_MINUTES;
    known.iter().filter(is_recent).cloned().collect()
}

/// Remembers who waits in these cases. `rows` are all requests of the poll.
///
/// If the server counted more who wait for one of the locks than the poll names, every request that waits for something
/// unknown can be one of them. With more such requests than missing ones, at least one of them waits for something else, and
/// nobody knows which.
pub fn speak_for<'a, S: 'a, L: 'a>(
    watch: &mut PollWatch,
    cases: &[LockCase<'a, ActivityPoint<S, L>>],
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
) {
    for case in cases {
        case.waiting.iter().for_each(|row| remember(watch, &row.key, case.link(KnownBy::Name)));
    }
    let mut incomplete = cases.iter().filter(|case| case.unnamed() > 0);
    let (Some(case), None) = (incomplete.next(), incomplete.next()) else { return };
    let named: BTreeSet<_> = cases.iter().flat_map(|case| &case.waiting).map(|row| &row.key).collect();
    let is_unknown = |row: &&ActivityPoint<S, L>| {
        row.request_wait().is_some() && row.waiting_on_lock.is_none() && !named.contains(&row.key)
    };
    let unknown: Vec<_> = rows.into_iter().filter(is_unknown).collect();
    if unknown.len() <= case.unnamed() {
        unknown.iter().for_each(|row| remember(watch, &row.key, case.link(KnownBy::Count)));
    }
}

/// Those of earlier polls go first when there are too many.
fn remember(watch: &mut PollWatch, request: &ActivityKey, case: CaseLink) {
    let at = watch.at.clone();
    let known = &mut watch.spoken_for;
    if let Some(one) = known.iter_mut().find(|one| one.request == *request) {
        one.until = at;
        if case.known_by <= one.case.known_by {
            one.case = case;
        }
        return;
    }
    if known.len() >= MAX_SPOKEN_FOR {
        let oldest = known.iter().enumerate().min_by_key(|(_, one)| &one.until);
        let Some(oldest) = oldest.filter(|(_, one)| one.until < at).map(|(place, _)| place) else { return };
        known.remove(oldest);
    }
    known.push(SpokenFor { request: request.clone(), from: at.clone(), until: at, case });
}

/// The case that speaks for all of these waits. If it speaks for all but one, that one waits for something else, and nobody
/// else would say so.
pub fn case_of(watch: &PollWatch, waits: &[Option<SampledWait>]) -> Option<CaseLink> {
    let cases = waits.iter().map(|wait| case_of_one(watch, wait.as_ref()?));
    of_the_most(cases.collect::<Option<Vec<_>>>()?)
}

/// A session runs one request at a time. So if a poll saw it wait for the lock between the first and the last sample, both
/// are about the same wait.
fn case_of_one(watch: &PollWatch, wait: &SampledWait) -> Option<CaseLink> {
    let is_this = |one: &&SpokenFor| {
        wait.session.as_ref() == Some(&one.request.session.id)
            && one.from <= wait.until
            && wait.from <= one.until
            && (one.case.known_by == KnownBy::Name || wait.can_be_unnamed)
    };
    let known = watch.spoken_for.iter().filter(is_this).max_by_key(|one| &one.until);
    known.map(|one| one.case.clone()).or_else(|| of_a_crowd(watch, wait))
}

/// The polls remember only so many requests, and those of earlier polls make room for new ones. So a poll had no place left
/// only if all of them waited at one moment. If that was during this wait, it can be one of the others.
fn of_a_crowd(watch: &PollWatch, wait: &SampledWait) -> Option<CaseLink> {
    let known = &watch.spoken_for;
    let last_began = known.iter().map(|one| &one.from).max()?.max(&wait.from);
    let first_ended = known.iter().map(|one| &one.until).min()?.min(&wait.until);
    let crowd = (known.len() >= MAX_SPOKEN_FOR && last_began <= first_ended).then_some(known)?;
    of_the_most(crowd.iter().map(|one| CaseLink { known_by: KnownBy::Crowd, ..one.case.clone() }))
}

/// The case that the most of them have, known in the least certain way.
fn of_the_most(cases: impl IntoIterator<Item = CaseLink>) -> Option<CaseLink> {
    let mut found = BTreeMap::<String, (usize, CaseLink)>::new();
    for case in cases {
        let (count, known) = found.entry(case.id.clone()).or_insert_with(|| (0, case.clone()));
        *count += 1;
        known.known_by = known.known_by.max(case.known_by);
    }
    found.into_values().max_by_key(|(count, _)| *count).map(|(_, case)| case)
}

/// What an incident says that was open before the case of the lock.
pub fn goes_on_in(case: &CaseLink) -> Message {
    let time = MessageValue::Timestamp(case.first_seen_at.as_str().into());
    match case.known_by {
        KnownBy::Name => message!("view.case.goes_on.named", time = time),
        KnownBy::Count => message!("view.case.goes_on.counted", time = time),
        KnownBy::Server => message!("view.case.goes_on.server", time = time),
        KnownBy::Crowd => message!("view.case.goes_on.crowd", time = time, count = MAX_SPOKEN_FOR),
    }
}

#[cfg(test)]
mod tests;
