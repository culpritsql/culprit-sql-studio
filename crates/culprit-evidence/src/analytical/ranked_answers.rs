//! Which answers a reader gets, and how far back they are looked for. The stores and every view use the same numbers, so
//! the same window has the same answers everywhere.
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    EpisodeRevision, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer, RankedAnswers},
    is_in_window,
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
};
mod analyses;
use analyses::Standing;
pub use analyses::{AnalysisRank, AnalysisRules, JUDGED_READ, JudgedAnalysis, JudgedRead, SHOWN_FIRST};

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
/// place of the row decides only between two deliveries of one analysis, which say the same.
pub const NEWEST_FIRST: &str = "Revision desc,Score desc,EndedAt desc,AnalysisId asc,RangeId asc,RowOrdinal asc";

/// Another question: what a cause was like when it was judged last. The lists of findings and of early warnings show that,
/// because they say what there is to do now. An answer about a window has the worst reading instead.
pub const JUDGED_LAST_FIRST: &str = "OriginalObservedUntil desc,InterpretationRecordedAt desc,FindingId asc";

/// What an answer rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Basis {
    /// An incident counts its answers.
    Revision(EpisodeRevision),
    /// A finding doesn't. It names its check.
    Check(String),
}

/// What one analysis says about one case.
#[derive(Clone, Debug)]
pub struct Reading {
    pub basis: Basis,
    pub answer: RankedAnswer,
}

impl Reading {
    fn revision(&self) -> Option<EpisodeRevision> {
        match self.basis {
            Basis::Revision(revision) => Some(revision),
            Basis::Check(_) => None,
        }
    }
}

/// Each case once, with its newest answer, and the worst cases first. The functions of the stores do the same with
/// [`JUDGED_READ`], [`WORST_FIRST`] and [`NEWEST_FIRST`].
///
/// `analyses` are all that looked, also those that found nothing. Of an incident each revision comes once already.
pub fn worst_first<'a>(
    analyses: impl IntoIterator<Item = JudgedAnalysis<'a>>,
    readings: impl IntoIterator<Item = Reading>,
    window: &PublishedResourceWindow,
) -> Result<RankedAnswers> {
    let window = Bounds::of(window)?;
    Ok(window.worst(cases(analyses, readings, &window)?))
}

fn is_incident(answer: &RankedAnswer) -> bool {
    answer.kind == DerivedAnswerKind::Incident
}

struct Bounds {
    from: UtcInstant,
    until: UtcInstant,
}

impl Bounds {
    fn of(window: &PublishedResourceWindow) -> Result<Self> {
        let instant = |at: &str| UtcInstant::parse(at).map_err(|_| DeliveryProblem::Integrity.error());
        Ok(Self { from: instant(&window.from)?, until: instant(&window.until)? })
    }

    /// The last step, because it needs to know everything that was seen of a case: an incident that ended belongs to the
    /// window if anybody still saw it there, and among equals the one that was seen last comes first.
    fn worst(&self, cases: Vec<RankedAnswer>) -> RankedAnswers {
        let belongs = |answer: &RankedAnswer| !is_incident(answer) || answer.is_open || answer.seen_until >= self.from;
        let mut worst: Vec<_> = cases.into_iter().filter(belongs).collect();
        worst.sort_by(RankedAnswer::compare);
        let cases = u32::try_from(worst.len()).unwrap_or(u32::MAX);
        worst.truncate(MOST_ANSWERS);
        RankedAnswers { cases, worst }
    }
}

/// Each case once, with its newest answer, in no order yet.
fn cases<'a>(
    analyses: impl IntoIterator<Item = JudgedAnalysis<'a>>,
    readings: impl IntoIterator<Item = Reading>,
    Bounds { from, until }: &Bounds,
) -> Result<Vec<RankedAnswer>> {
    let mut cases: BTreeMap<(bool, String), Case<'_>> = BTreeMap::new();
    for (read, next) in Standing::of(analyses).counting(readings)? {
        let seen = &next.answer;
        let is_in_window = match is_incident(seen) {
            true => seen.seen_from < *until,
            false => is_in_window([&seen.seen_from, &seen.seen_until], [from, until]),
        };
        if !is_in_window {
            continue;
        }
        match cases.entry((!is_incident(seen), seen.case_id.clone())) {
            Entry::Vacant(slot) => {
                slot.insert(Case::new(next, read));
            }
            Entry::Occupied(mut slot) => slot.get_mut().add(next, read),
        }
    }
    Ok(cases.into_values().map(Case::listed).collect())
}

/// All readings of one case. What they saw together stays apart from the answer that counts, because the next reading is
/// compared with that answer alone.
struct Case<'a> {
    counts: Reading,
    seen_from: UtcInstant,
    seen_until: UtcInstant,
    reads: BTreeSet<JudgedRead<'a>>,
}

impl<'a> Case<'a> {
    fn new(first: Reading, read: JudgedRead<'a>) -> Self {
        let answer = &first.answer;
        Self {
            seen_from: answer.seen_from.clone(),
            seen_until: answer.seen_until.clone(),
            reads: BTreeSet::from([read]),
            counts: first,
        }
    }

    fn add(&mut self, next: Reading, read: JudgedRead<'a>) {
        let answer = &next.answer;
        self.seen_from = self.seen_from.clone().min(answer.seen_from.clone());
        self.seen_until = self.seen_until.clone().max(answer.seen_until.clone());
        self.reads.insert(read);
        if newest(&next, &self.counts).is_gt() {
            self.counts = next;
        }
    }

    fn listed(self) -> RankedAnswer {
        let readings = u32::try_from(self.reads.len()).unwrap_or(u32::MAX);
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

/// One page of a window: the analyses with the newest answer about some of its cases.
#[derive(Clone, Copy, Debug)]
pub struct CountedPage<'a> {
    /// How many the window has in all.
    pub cases: u32,
    /// Those that this page answers, each with the ID of its analysis.
    pub answered: &'a [(String, CountedCase)],
}

/// The answers of the analyses of one page as answers about the whole window. What they say about any other case is old,
/// or an analysis on another page overrules it.
pub fn of_the_window<'a>(
    analyses: impl IntoIterator<Item = JudgedAnalysis<'a>>,
    readings: impl IntoIterator<Item = Reading>,
    window: &PublishedResourceWindow,
    page: CountedPage<'_>,
) -> Result<RankedAnswers> {
    let counted = |answer: &RankedAnswer| {
        page.answered.iter().find(|(_, case)| case.kind == answer.kind && case.case_id == answer.case_id)
    };
    let is_answered = |reading: &Reading| match (counted(&reading.answer), &reading.basis) {
        (Some((analysis, _)), Basis::Check(_)) => *analysis == reading.answer.analysis_id,
        // The reader chose the analysis of each revision itself.
        (Some(_), Basis::Revision(_)) => true,
        (None, _) => false,
    };
    let window = Bounds::of(window)?;
    let mut answers = cases(analyses, readings.into_iter().filter(is_answered), &window)?;
    for answer in &mut answers {
        if let Some((_, case)) = counted(answer) {
            answer.seen_from = answer.seen_from.clone().min(case.seen_from.clone());
            answer.seen_until = answer.seen_until.clone().max(case.seen_until.clone());
            answer.readings = answer.readings.max(case.readings);
        }
    }
    Ok(RankedAnswers { cases: page.cases, ..window.worst(answers) })
}

/// The next answer about an incident corrects the one before. Of a finding the worst reading counts. The greatest is the
/// first one by [`NEWEST_FIRST`].
fn newest(next: &Reading, known: &Reading) -> Ordering {
    let score = next.answer.score.total_cmp(&known.answer.score);
    let until = || next.answer.seen_until.cmp(&known.answer.seen_until);
    // Between equals the ID decides, so that the order in which they were read never does.
    let id = || known.answer.analysis_id.cmp(&next.answer.analysis_id);
    next.revision().cmp(&known.revision()).then(score).then_with(until).then_with(id)
}

#[cfg(test)]
mod tests;
