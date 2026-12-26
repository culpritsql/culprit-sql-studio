//! Which answers a reader gets, and how far back they are looked for. The stores and every view use the same numbers, so
//! the same window has the same answers everywhere.
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    EpisodeRevision, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer, RankedAnswers},
    is_in_window,
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// The worst ones of a window. How many there are in all is told with each of them.
pub const MOST_ANSWERS: usize = 50;

/// How many new cases an alert names, the worst first. After an outage hundreds can arrive at once, so it only counts the
/// others.
pub const MOST_NEW_CASES: usize = 10;

/// An incident that began before the window and still goes on belongs to it. If nothing new was saved about it for so
/// long, nobody can say that it still goes on.
pub const OPEN_WITHOUT_NEWS_DAYS: u32 = 7;

/// [`RankedAnswer::compare`] in the columns of the stores. KQL and SQL write it alike, and each kind has its name there.
pub const WORST_FIRST: &str = "Score desc,SeenUntil desc,Kind desc,CaseId asc";

/// The same for the answers about one case, of which only the first counts. `EndedAt` is the end that one of them saw. The
/// place of the row decides only between equals, so that the same question has the same answer each time.
pub const NEWEST_FIRST: &str = "Revision desc,Score desc,EndedAt desc,RangeId asc,RowOrdinal asc";

/// Which analysis of a revision counts when several versions of the rules analyzed it: the one by the current rules, and
/// otherwise the newest. The warehouse's reader chooses in the same order.
pub const SHOWN_FIRST: &str = "ConfiguredRules desc,RecordedAt desc,AnalysisId desc";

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
    let mut cases: BTreeMap<(bool, String), Case> = BTreeMap::new();
    for next in readings {
        let seen = &next.answer;
        let is_in_window = match is_incident(seen) {
            true => seen.seen_from < until,
            false => is_in_window([&seen.seen_from, &seen.seen_until], [&from, &until]),
        };
        if !is_in_window {
            continue;
        }
        match cases.entry((!is_incident(seen), seen.case_id.clone())) {
            Entry::Vacant(slot) => {
                slot.insert(Case::new(next));
            }
            Entry::Occupied(mut slot) => slot.get_mut().add(next),
        }
    }
    let belongs = |answer: &RankedAnswer| !is_incident(answer) || answer.is_open || answer.seen_until >= from;
    let mut worst: Vec<_> = cases.into_values().map(Case::listed).filter(belongs).collect();
    worst.sort_by(RankedAnswer::compare);
    let cases = u32::try_from(worst.len()).unwrap_or(u32::MAX);
    worst.truncate(MOST_ANSWERS);
    Ok(RankedAnswers { cases, worst })
}

/// All readings of one case. What they saw together stays apart from the answer that counts, because the next reading is
/// compared with that answer alone.
struct Case {
    counts: Reading,
    seen_from: UtcInstant,
    seen_until: UtcInstant,
    analyses: BTreeSet<String>,
}

impl Case {
    fn new(first: Reading) -> Self {
        let answer = &first.answer;
        Self {
            seen_from: answer.seen_from.clone(),
            seen_until: answer.seen_until.clone(),
            analyses: BTreeSet::from([answer.analysis_id.clone()]),
            counts: first,
        }
    }

    fn add(&mut self, next: Reading) {
        let answer = &next.answer;
        self.seen_from = self.seen_from.clone().min(answer.seen_from.clone());
        self.seen_until = self.seen_until.clone().max(answer.seen_until.clone());
        self.analyses.insert(answer.analysis_id.clone());
        if is_newer(&next, &self.counts) {
            self.counts = next;
        }
    }

    fn listed(self) -> RankedAnswer {
        let readings = u32::try_from(self.analyses.len()).unwrap_or(u32::MAX);
        RankedAnswer { seen_from: self.seen_from, seen_until: self.seen_until, readings, ..self.counts.answer }
    }
}

/// What all analyses of a window saw of one case. The warehouse counts that, so that nobody has to read them all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedCase {
    pub kind: DerivedAnswerKind,
    pub case_id: String,
    pub seen_from: UtcInstant,
    pub seen_until: UtcInstant,
    pub readings: u32,
}

/// The answers of a few analyses as answers about the whole window with `cases` in all. The analyses were chosen because
/// they have the newest answer about a case in `counted`. What they say about any other case is old: the analysis with the
/// newest answer about it is on another page.
pub fn of_the_window(read: RankedAnswers, cases: u32, counted: &[CountedCase]) -> RankedAnswers {
    let listed = read.worst.into_iter().filter_map(|answer| {
        let case = counted.iter().find(|case| case.kind == answer.kind && case.case_id == answer.case_id)?;
        Some(RankedAnswer {
            seen_from: answer.seen_from.clone().min(case.seen_from.clone()),
            seen_until: answer.seen_until.clone().max(case.seen_until.clone()),
            readings: answer.readings.max(case.readings),
            ..answer
        })
    });
    let mut worst: Vec<_> = listed.collect();
    worst.sort_by(RankedAnswer::compare);
    RankedAnswers { cases, worst }
}

/// The next answer about an incident corrects the one before. Of a finding the worst reading counts.
fn is_newer(next: &Reading, known: &Reading) -> bool {
    let score = next.answer.score.total_cmp(&known.answer.score);
    let until = || next.answer.seen_until.cmp(&known.answer.seen_until);
    // Between equals the ID decides, so that the order in which they were read never does.
    let id = || known.answer.analysis_id.cmp(&next.answer.analysis_id);
    next.revision.cmp(&known.revision).then(score).then_with(until).then_with(id).is_gt()
}

#[cfg(test)]
mod tests;
