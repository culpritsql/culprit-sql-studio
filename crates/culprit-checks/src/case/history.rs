//! What a read of the query history adds to a case. The history has an hour only when it is over, so such a read often
//! comes long after the statement was seen. It makes a case stronger and never weaker.
use super::merge::{differ, shown_bytes};
use culprit_model::{
    derived_diagnosis::DerivedPlanLink,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::participants::{
        DerivedHistoryMatch as History, DerivedHistoryPlan, DerivedParticipant, DerivedParticipants, DerivedStatement,
    },
};

mod found;
pub use found::find_in_history;
pub(super) use found::is_counted_as;

/// What a read of the history says about one statement.
#[derive(Clone, Debug, PartialEq)]
pub struct FoundStatement {
    pub history: History,
    /// `None` if the history doesn't have it either, or if the queries that this can be have several.
    pub text: Option<DefinitionPayload>,
}

/// The case with what a later read says about its statements. `None` if that is nothing new. `find` is what the engine
/// says about one of them.
pub fn with_later_history(
    case: &DerivedParticipants,
    find: impl Fn(&DerivedParticipant, &DerivedStatement) -> Option<FoundStatement>,
) -> Option<DerivedParticipants> {
    let mut better = case.clone();
    let mut is_better = false;
    for (entry, before) in better.entries.iter_mut().zip(&case.entries) {
        for statement in &mut entry.statements {
            let known = statement.statement();
            let Some(FoundStatement { history: found, text }) = find(before, known) else { continue };
            let is_stronger = says_more(&found, known.history.as_ref());
            let text = text.filter(|text| is_missing(&known.sql) || is_stronger && completes(text, &known.sql));
            is_better |= is_stronger || text.is_some();
            if is_stronger {
                let history = match known.history.clone() {
                    Some(mut history) => {
                        strengthen(&mut history, found);
                        history
                    }
                    None => found,
                };
                statement.found_in_history(history);
            }
            if let Some(text) = text {
                statement.text_was_found(text);
            }
        }
    }
    is_better.then_some(better)
}

/// One that had no room in the case would have none the next time either.
fn is_missing(sql: &DefinitionPayload) -> bool {
    matches!(sql, DefinitionPayload::Unavailable { reason } if *reason != PayloadUnavailable::KeptInOriginal)
}

/// Whether the text shows more of the same statement.
fn completes(text: &DefinitionPayload, known: &DefinitionPayload) -> bool {
    shown_bytes(text) > shown_bytes(known) && !differ(text, known)
}

/// Every hour finds the same query again. Only a stronger match is news, or a plan where none was known, or the plan
/// that ran where only others were.
fn says_more(found: &History, known: Option<&History>) -> bool {
    let Some(known) = known else { return true };
    let ran = |plans: &[DerivedHistoryPlan]| plans.iter().any(|plan| plan.link == DerivedPlanLink::Running);
    match (found, known) {
        (History::Exact { query, plans, .. }, History::Exact { query: before, plans: earlier, .. }) => {
            query == before && (earlier.is_empty() && !plans.is_empty() || ran(plans) && !ran(earlier))
        }
        _ => strength(found) > strength(known),
    }
}

fn strength(found: &History) -> u8 {
    match found {
        History::NoMatch { .. } => 0,
        History::Ambiguous { .. } => 1,
        History::Family { .. } => 2,
        History::Exact { .. } | History::Recorded { .. } => 3,
    }
}

/// Two readings that found it as different queries can't both be right, and neither is dropped.
pub(super) fn found_another(one: &History, other: &History) -> bool {
    matches!((one, other), (History::Exact { query, .. }, History::Exact { query: other, .. }) if query != other)
}

pub(super) fn strengthen(known: &mut History, later: History) {
    if let (History::Exact { plans, evidence, .. }, History::Exact { plans: more, evidence: receipts, .. }) =
        (&mut *known, &later)
    {
        for plan in more {
            match plans.iter_mut().find(|known| known.identity == plan.identity) {
                Some(known) if plan.link == DerivedPlanLink::Running => known.link = plan.link,
                Some(_) => {}
                None => plans.push(plan.clone()),
            }
        }
        // The same row, read again with the next capture, shows nothing new.
        let is_new = |row: &DiagnosticEvidenceRef| !evidence.iter().any(|known| known.native_key == row.native_key);
        let new: Vec<_> = receipts.iter().filter(|row| is_new(row)).cloned().collect();
        evidence.extend(new);
    } else if strength(&later) > strength(known) {
        *known = later;
    }
}

#[cfg(test)]
mod tests;
