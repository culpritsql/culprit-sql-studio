//! Which statements did most of the work of a period. A reader can order a list by one kind of work
//! ([`QueryOrder`]). A recorded period is ranked by every kind at once, because the statement that waits for most locks
//! can need very little time.
use crate::query_family::{
    followed::{has_text, hash, shares_hash},
    recorded::{Recognized, families, list_main_members, statement_id},
};
use culprit_check_kit::recorded_statement::RecordedStatements;
use culprit_model::workload::{
    family::{
        FamilyDifference, RecordedInterval, RecordedQuery, RecordedWork, StatementFamily, StatementId,
        UndescribedQuery, WorkExtent,
    },
    share::{
        MAX_RANKED_STATEMENTS, OmittedStatements, RankedStatements, RecognizedStatements, StatementsWithoutText,
        WorkMeasure,
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod window;
pub use culprit_model::workload::QueryOrder;
pub use window::rank_window;

/// How many statements each kind of work brings into the list, as long as there's room.
const PER_MEASURE: usize = 5;

/// How many statements that aren't listed are named for one that has the same hash. More of them don't say more.
const SAME_HASH: usize = 2;

/// The main statements of one interval.
pub fn rank_statements(engine: &dyn RecordedStatements, recorded: RecordedInterval<'_>) -> RecognizedStatements {
    let (RecognizedStatements { mut ranked, ids, .. }, undescribed) = recognize(engine, recorded);
    let mut omitted = ranked.omitted.take().unwrap_or_else(OmittedStatements::nothing);
    let (without_text, unknown) = known_by_hash(&ranked.statements, undescribed);
    unknown.iter().for_each(|query| add_unknown(&mut omitted, query));
    let listed = main_statements(std::slice::from_ref(&ranked));
    // The page of the hour has room for those that would be in the list if anybody knew their text.
    let candidates = candidates(std::slice::from_ref(&ranked)).chain(without_text.iter().map(WithoutText::candidate));
    let main = main_of(&candidates.collect::<Vec<_>>());
    let (main, rest): (Vec<_>, Vec<_>) = without_text.into_iter().partition(|one| main.contains(&one.id));
    rest.iter().for_each(|one| omitted.add_both(&one.own, &one.nested));
    ranked.omitted = Some(omitted);
    let mut ranked = keep(ranked, &listed);
    let others = ranked.omitted.clone();
    for one in &main {
        ranked.omitted.get_or_insert_with(OmittedStatements::nothing).add_both(&one.own, &one.nested);
    }
    put_in_order(&mut ranked.statements);
    let statements = main.into_iter().map(|one| (one.id.clone(), one.candidate().work)).collect();
    RecognizedStatements { ranked, ids, without_text: Some(StatementsWithoutText { statements, others }) }
}

/// Every statement of one interval, in no order. [`rank_window`] needs all of them, because a statement that did little
/// in each interval can have done most of them all.
pub fn recognize_statements(engine: &dyn RecordedStatements, recorded: RecordedInterval<'_>) -> RecognizedStatements {
    let (mut recognized, undescribed) = recognize(engine, recorded);
    if !undescribed.is_empty() {
        // Another interval can have the text, so nobody knows yet which of these belong to a statement with a text.
        let omitted = recognized.ranked.omitted.get_or_insert_with(OmittedStatements::nothing);
        undescribed.iter().for_each(|(_, query)| add_unknown(omitted, query));
    }
    recognized
}

/// The second part are the queries without a definition, each with the ID that its hash gives it.
fn recognize<'a>(
    engine: &dyn RecordedStatements,
    recorded: RecordedInterval<'a>,
) -> (RecognizedStatements, Vec<(Option<StatementId>, UndescribedQuery<'a>)>) {
    let RecordedInterval { whole, queries, undescribed, unlisted } = recorded;
    let Recognized { families, ids } = families(engine, &whole.interval, &queries);
    // Nobody can say which statement such a query is, but its work still counts.
    let unknown = queries.iter().zip(&ids).filter(|(_, id)| id.is_none()).map(|(query, _)| &query.work);
    let mut omitted = unlisted.unwrap_or_else(OmittedStatements::nothing);
    unknown.for_each(|work| omitted.add(work, false));
    let ranked = RankedStatements {
        whole: vec![whole],
        statements: families,
        omitted: (omitted.statements > 0).then_some(omitted),
        compared: Vec::new(),
        call_patterns: Vec::new(),
        followed: Vec::new(),
        contended: None,
        growing: None,
    };
    let undescribed = undescribed.into_iter().map(|query| (id_of(engine, &query), query)).collect();
    (RecognizedStatements { ranked, ids, without_text: None }, undescribed)
}

fn id_of(engine: &dyn RecordedStatements, query: &UndescribedQuery<'_>) -> Option<StatementId> {
    let nothing = BTreeMap::new();
    let recorded = RecordedQuery {
        query: query.query?,
        context: &nothing,
        text: None,
        plans: vec![],
        work: RecordedWork::nothing(),
    };
    statement_id(engine.identify(&recorded)?.hash, None)
}

fn add_unknown(omitted: &mut OmittedStatements, query: &UndescribedQuery<'_>) {
    if query.is_nested { omitted.add_nested(&query.work, false) } else { omitted.add(&query.work, false) }
}

/// A statement of which only the hash is known, and no other one of the interval has the same.
struct WithoutText {
    id: StatementId,
    /// Without what it did for others.
    own: RecordedWork,
    nested: RecordedWork,
}

impl WithoutText {
    fn candidate(&self) -> Candidate<'_> {
        let mut work = self.own.clone();
        work.add(&self.nested);
        Candidate { id: &self.id, work }
    }
}

/// The second part are the queries that can be a part of one of these statements.
fn known_by_hash<'a>(
    statements: &[StatementFamily],
    undescribed: Vec<(Option<StatementId>, UndescribedQuery<'a>)>,
) -> (Vec<WithoutText>, Vec<UndescribedQuery<'a>>) {
    let (mut found, mut unknown) = (BTreeMap::<StatementId, WithoutText>::new(), Vec::new());
    let ids: BTreeSet<_> = undescribed.iter().filter_map(|(id, _)| id.clone()).collect();
    let mut by_hash = HashMap::<_, Vec<_>>::new();
    for id in statements.iter().map(|statement| &statement.id).chain(&ids) {
        by_hash.entry(hash(id)).or_default().push(id);
    }
    // The only one with this hash is the statement itself.
    let is_alone = |id: &StatementId| by_hash[&hash(id)].iter().filter(|other| shares_hash(other, id)).count() == 1;
    for (id, query) in undescribed {
        let Some(id) = id.filter(is_alone) else {
            unknown.push(query);
            continue;
        };
        let nothing = RecordedWork::nothing;
        let one = found.entry(id.clone()).or_insert_with(|| WithoutText { id, own: nothing(), nested: nothing() });
        if query.is_nested { &mut one.nested } else { &mut one.own }.add(&query.work);
    }
    (found.into_values().collect(), unknown)
}

/// What isn't listed stays in the sums.
fn keep(mut interval: RankedStatements, listed: &BTreeSet<StatementId>) -> RankedStatements {
    let mut omitted = interval.omitted.take().unwrap_or_else(OmittedStatements::nothing);
    let (kept, rest): (Vec<_>, Vec<_>) =
        interval.statements.into_iter().partition(|statement| listed.contains(&statement.id));
    rest.iter().for_each(|statement| leave_out(&mut omitted, statement));
    let of_same_hash = kept.iter().flat_map(|listed| {
        rest.iter().map(|other| &other.id).filter(|other| shares_hash(&listed.id, other)).take(SAME_HASH)
    });
    omitted.same_hash = of_same_hash.collect::<BTreeSet<_>>().into_iter().cloned().collect();
    interval.statements = kept;
    interval.omitted = (omitted.statements > 0).then_some(omitted);
    interval
}

/// The callers already have the work of a statement that others called. If it also ran by itself, its family doesn't say
/// which part that was.
fn leave_out(omitted: &mut OmittedStatements, statement: &StatementFamily) {
    let (work, identified) = (statement.work(), is_proven(&statement.id));
    if !statement.also_in_callers {
        return omitted.add(&work, identified);
    }
    omitted.add_nested(&work, identified);
    if statement.differs_in.contains(&FamilyDifference::Nesting) {
        omitted.work.extent = WorkExtent::AtLeast;
    }
}

/// The ones with the most time come first, and so do the queries of each.
fn put_in_order(statements: &mut [StatementFamily]) {
    let time = |statement: &StatementFamily| statement.work().elapsed_ms.unwrap_or(f64::NEG_INFINITY);
    statements.sort_by(|first, second| time(second).total_cmp(&time(first)));
    statements.iter_mut().for_each(list_main_members);
}

/// Queries that only share a hash may be several statements, or a part of another one.
fn is_proven(id: &StatementId) -> bool {
    has_text(id)
}

struct Candidate<'a> {
    id: &'a StatementId,
    /// In all intervals together.
    work: RecordedWork,
}

impl Candidate<'_> {
    /// An unknown time comes after every known one.
    fn time(&self) -> f64 {
        self.work.elapsed_ms.unwrap_or(f64::NEG_INFINITY)
    }
}

/// Every kind of work brings its first statement before any brings its second, so a kind with little work isn't pushed
/// out by one with a lot.
fn main_statements(intervals: &[RankedStatements]) -> BTreeSet<StatementId> {
    main_of(&candidates(intervals).collect::<Vec<_>>())
}

fn candidates(intervals: &[RankedStatements]) -> impl Iterator<Item = Candidate<'_>> {
    let mut work = BTreeMap::<_, RecordedWork>::new();
    for statement in intervals.iter().flat_map(|interval| &interval.statements) {
        work.entry(&statement.id).or_insert_with(RecordedWork::nothing).add(&statement.work());
    }
    work.into_iter().map(|(id, work)| Candidate { id, work })
}

fn main_of(candidates: &[Candidate<'_>]) -> BTreeSet<StatementId> {
    let orders: Vec<_> = measures(candidates)
        .into_iter()
        .map(|measure| descending(candidates, |work| work.amount(measure)))
        // One that only fails can need so little that no kind of work brings it.
        .chain([descending(candidates, slowest_run_above_average), descending(candidates, |work| work.failed_calls)])
        .collect();
    let mut listed = BTreeSet::new();
    for at in (0..PER_MEASURE).flat_map(|place| orders.iter().filter_map(move |order| order.get(place))) {
        if listed.len() < MAX_RANKED_STATEMENTS {
            listed.insert(candidates[*at].id.clone());
        }
    }
    listed
}

/// Every kind of wait that a statement had is a kind of work of its own.
fn measures(candidates: &[Candidate<'_>]) -> BTreeSet<WorkMeasure> {
    let waits = candidates.iter().filter_map(|candidate| candidate.work.totals.waits.as_ref());
    WorkMeasure::WITHOUT_WAITS
        .into_iter()
        .chain(waits.flat_map(|waits| waits.known_ms.keys()).map(|class| WorkMeasure::Wait { class: *class }))
        .collect()
}

/// How irregular a statement is. One run says nothing about that.
fn slowest_run_above_average(work: &RecordedWork) -> Option<f64> {
    let average = work.elapsed_ms.filter(|_| work.calls > 1.0)? / work.calls;
    Some(work.longest_ms? - average)
}

/// Positions with an amount above zero, the largest first. An unknown amount has no place. Queries that only share a
/// hash may be several statements, so they never come before a proven one with the same amount. Among equals, the one
/// that needed more time comes first.
fn descending(candidates: &[Candidate<'_>], amount: impl Fn(&RecordedWork) -> Option<f64>) -> Vec<usize> {
    let mut known: Vec<_> = candidates
        .iter()
        .enumerate()
        .filter_map(|(at, candidate)| Some((at, candidate, amount(&candidate.work).filter(|amount| *amount > 0.0)?)))
        .collect();
    known.sort_by(|(_, one, first), (_, other, second)| {
        let by_proof = || is_proven(other.id).cmp(&is_proven(one.id));
        second.total_cmp(first).then_with(by_proof).then_with(|| other.time().total_cmp(&one.time()))
    });
    known.into_iter().map(|(at, ..)| at).collect()
}

#[cfg(test)]
pub(crate) mod tests;
