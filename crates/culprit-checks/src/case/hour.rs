//! What the hour of a wait says about the statement that the case is about. A poll sees one wait. The query history has all
//! the waits of the hour, so it says whether the statement always waits like this. It doesn't say how bad the case is, so
//! the score doesn't depend on it.
use super::verdict::moments;
use culprit_model::{
    WaitClass,
    time::ObservationBounds,
    workload::{
        family::StatementFamily,
        share::{RankedStatements, RecordedShare, WorkMeasure},
    },
};
use culprit_protocol::derived_diagnosis::DerivedCase;
use std::collections::BTreeSet;

/// Its part of all waiting of the kind that this case is about, the largest first. Empty if nobody was seen waiting in this
/// hour, or if nobody knows which statement of the hour it is.
pub fn waits_of_its_hour(
    case: &DerivedCase,
    hour: &RankedStatements,
    class_of: impl Fn(&str) -> Option<WaitClass>,
) -> Vec<RecordedShare> {
    let ran = case.first_queries();
    let is_it = |one: &&StatementFamily| one.members.iter().any(|member| ran.contains(&&member.query));
    let mut found = hour.statements.iter().filter(is_it);
    // Only one of them can be the one that was seen.
    let (Some(statement), None) = (found.next(), found.next()) else { return Vec::new() };
    let classes: BTreeSet<_> = waited_for(case).filter_map(class_of).collect();
    let shares = classes.into_iter().filter_map(|class| hour.share(statement, WorkMeasure::Wait { class }));
    let mut shares: Vec<_> = shares.filter(|share| share.own > 0.0 && saw_a_wait(case, share)).collect();
    shares.sort_by(|one, other| other.ratio().total_cmp(&one.ratio()));
    shares
}

/// Whether this is news for the case. The same hour can be read again with other numbers, and then the last ones count. The
/// hour of an earlier wait never replaces that of a later one.
pub fn is_news(case: &DerivedCase, waits: &[RecordedShare]) -> bool {
    let end = |shares: &[RecordedShare]| {
        shares.iter().filter_map(|share| ObservationBounds::new(&share.from, &share.until)).map(|hour| hour.end()).max()
    };
    let known = &case.impact.shares;
    !waits.is_empty() && *waits != **known && end(waits) >= end(known)
}

/// What others held, not what the server itself was busy with.
fn waited_for(case: &DerivedCase) -> impl Iterator<Item = &str> {
    let named = &case.participants;
    let shared = named.shared_waits.iter().flat_map(|wait| &wait.by_type).map(|kind| kind.wait_type.as_str());
    named.edges.iter().filter_map(|edge| edge.wait_type.as_deref()).chain(shared)
}

fn saw_a_wait(case: &DerivedCase, share: &RecordedShare) -> bool {
    let hour = ObservationBounds::new(&share.from, &share.until);
    hour.is_some_and(|hour| moments(&case.participants).keys().any(|at| hour.contains(at)))
}

#[cfg(test)]
mod tests;
