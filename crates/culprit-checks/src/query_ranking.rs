//! Which statements did most of the work of a period. A reader can order a list by one kind of work
//! ([`QueryOrder`]). A recorded period is ranked by every kind at once, because the statement that waits for most locks
//! can need very little time.
use crate::query_family::recorded::{Recognized, families};
use culprit_check_kit::recorded_statement::RecordedStatements;
use culprit_model::workload::{
    family::{FamilyBasis, RecordedInterval, RecordedPeriod, RecordedWork, StatementFamily},
    share::{MAX_RANKED_STATEMENTS, OmittedStatements, RankedStatements, RecognizedStatements, WorkMeasure},
};
use std::collections::BTreeSet;

pub use culprit_model::workload::QueryOrder;

/// How many statements each kind of work brings into the list, as long as there's room.
const PER_MEASURE: usize = 5;

pub fn rank_statements(engine: &dyn RecordedStatements, recorded: RecordedInterval<'_>) -> RecognizedStatements {
    let RecordedInterval { whole, queries, undescribed } = recorded;
    let Recognized { families, ids } = families(engine, &whole.interval, &queries);
    // Nobody can say which statement such a query is, but its work still counts.
    let unknown = queries.iter().zip(&ids).filter(|(_, id)| id.is_none()).map(|(query, _)| &query.work);
    let ranked = select(families, unknown.chain(&undescribed), vec![whole]);
    RecognizedStatements { ranked, ids }
}

struct Candidate {
    statement: StatementFamily,
    work: RecordedWork,
}

impl Candidate {
    /// An unknown time comes after every known one.
    fn time(&self) -> f64 {
        self.work.elapsed_ms.unwrap_or(f64::NEG_INFINITY)
    }

    /// Queries that only share a hash may be several statements, or a part of another one.
    fn is_proven(&self) -> bool {
        self.statement.basis == FamilyBasis::VerifiedDefinition
    }
}

/// Every kind of work brings its first statement before any brings its second, so a kind with little work isn't pushed
/// out by one with a lot.
fn select<'a>(
    statements: Vec<StatementFamily>,
    unknown: impl Iterator<Item = &'a RecordedWork>,
    whole: Vec<RecordedPeriod>,
) -> RankedStatements {
    let candidates: Vec<_> =
        statements.into_iter().map(|statement| Candidate { work: statement.work(), statement }).collect();
    let orders: Vec<_> = measures(&candidates)
        .into_iter()
        .map(|measure| descending(&candidates, |work| work.amount(measure)))
        .chain([descending(&candidates, slowest_run_above_average)])
        .collect();
    let mut listed = BTreeSet::new();
    for at in (0..PER_MEASURE).flat_map(|place| orders.iter().filter_map(move |order| order.get(place))) {
        if listed.len() < MAX_RANKED_STATEMENTS {
            listed.insert(*at);
        }
    }
    let mut omitted =
        OmittedStatements { statements: 0, work: RecordedWork::nothing(), unidentified: RecordedWork::nothing() };
    let mut leave_out = |work: &RecordedWork, identified: bool| {
        omitted.statements = omitted.statements.saturating_add(1);
        omitted.work.add(work);
        if !identified {
            omitted.unidentified.add(work);
        }
    };
    unknown.for_each(|work| leave_out(work, false));
    let mut kept = Vec::new();
    for (at, candidate) in candidates.into_iter().enumerate() {
        if listed.contains(&at) { kept.push(candidate) } else { leave_out(&candidate.work, candidate.is_proven()) }
    }
    kept.sort_by(|first, second| second.time().total_cmp(&first.time()));
    RankedStatements {
        whole,
        statements: kept.into_iter().map(|candidate| candidate.statement).collect(),
        omitted: (omitted.statements > 0).then_some(omitted),
        compared: Vec::new(),
        call_patterns: Vec::new(),
    }
}

/// Every kind of wait that a statement had is a kind of work of its own.
fn measures(candidates: &[Candidate]) -> BTreeSet<WorkMeasure> {
    use WorkMeasure::{Calls, Cpu, Elapsed, LogicalReads, PhysicalReads, Rows};
    let waits = candidates.iter().filter_map(|candidate| candidate.work.totals.waits.as_ref());
    [Elapsed, Cpu, Calls, Rows, LogicalReads, PhysicalReads]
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
fn descending(candidates: &[Candidate], amount: impl Fn(&RecordedWork) -> Option<f64>) -> Vec<usize> {
    let mut known: Vec<_> = candidates
        .iter()
        .enumerate()
        .filter_map(|(at, candidate)| Some((at, candidate, amount(&candidate.work).filter(|amount| *amount > 0.0)?)))
        .collect();
    known.sort_by(|(_, one, first), (_, other, second)| {
        let by_proof = || other.is_proven().cmp(&one.is_proven());
        second.total_cmp(first).then_with(by_proof).then_with(|| other.time().total_cmp(&one.time()))
    });
    known.into_iter().map(|(at, ..)| at).collect()
}

#[cfg(test)]
mod tests;
