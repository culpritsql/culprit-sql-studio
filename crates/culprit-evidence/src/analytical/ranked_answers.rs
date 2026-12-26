//! Which answers a reader gets, and how far back they are looked for. The stores and every view use the same numbers, so
//! the same window has the same answers everywhere.
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    EpisodeRevision, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer, RankedAnswers},
};
use std::collections::BTreeMap;

/// The worst ones of a window. How many there are in all is told with each of them.
pub const MOST_ANSWERS: usize = 50;

/// An incident that began before the window and still goes on belongs to it. If nothing new was saved about it for so
/// long, nobody can say that it still goes on.
pub const OPEN_WITHOUT_NEWS_DAYS: u32 = 7;

/// [`RankedAnswer::compare`] in the columns of the stores. KQL and SQL write it alike, and each kind has its name there.
pub const WORST_FIRST: &str = "Score desc,SeenUntil desc,Kind desc,CaseId asc";

/// The same for the answers about one case, of which only the first counts. `EndedAt` is the end that one of them saw. The
/// place of the row decides only between equals, so that the same question has the same answer each time.
pub const NEWEST_FIRST: &str = "Revision desc,Score desc,EndedAt desc,RangeId asc,RowOrdinal asc";

/// What one analysis says about one case. An incident counts its answers, a finding doesn't.
#[derive(Clone, Debug)]
pub struct Reading {
    pub revision: Option<EpisodeRevision>,
    pub answer: RankedAnswer,
}

/// Each case once, with its newest answer, and the worst cases first. The functions of the stores do the same with
/// [`WORST_FIRST`] and [`NEWEST_FIRST`].
pub fn worst_first(
    readings: impl IntoIterator<Item = Reading>,
    window: &PublishedResourceWindow,
) -> Result<RankedAnswers> {
    let instant = |at: &str| UtcInstant::parse(at).map_err(|_| DeliveryProblem::Integrity.error());
    let (from, until) = (instant(&window.from)?, instant(&window.until)?);
    let is_incident = |answer: &RankedAnswer| answer.kind == DerivedAnswerKind::Incident;
    let mut cases: BTreeMap<(bool, String), Reading> = BTreeMap::new();
    for next in readings {
        let seen = &next.answer;
        if seen.seen_from >= until || !is_incident(seen) && seen.seen_until < from {
            continue;
        }
        let key = (!is_incident(seen), seen.case_id.clone());
        let Some(known) = cases.get_mut(&key) else {
            cases.insert(key, next);
            continue;
        };
        let seen_from = known.answer.seen_from.clone().min(next.answer.seen_from.clone());
        let seen_until = known.answer.seen_until.clone().max(next.answer.seen_until.clone());
        let readings = known.answer.readings + u32::from(known.answer.analysis_id != next.answer.analysis_id);
        if is_newer(&next, known) {
            *known = next;
        }
        known.answer = RankedAnswer { seen_from, seen_until, readings, ..known.answer.clone() };
    }
    let belongs = |answer: &RankedAnswer| !is_incident(answer) || answer.is_open || answer.seen_until >= from;
    let mut worst: Vec<_> = cases.into_values().map(|known| known.answer).filter(belongs).collect();
    worst.sort_by(RankedAnswer::compare);
    let cases = u32::try_from(worst.len()).unwrap_or(u32::MAX);
    worst.truncate(MOST_ANSWERS);
    Ok(RankedAnswers { cases, worst })
}

/// The next answer about an incident corrects the one before. Of a finding the worst reading counts.
fn is_newer(next: &Reading, known: &Reading) -> bool {
    let order = |one: &Reading| (one.revision, one.answer.seen_until.clone());
    let score = next.answer.score.total_cmp(&known.answer.score);
    next.revision.cmp(&known.revision).then(score).then_with(|| order(next).cmp(&order(known))).is_gt()
}

#[cfg(test)]
mod tests;
