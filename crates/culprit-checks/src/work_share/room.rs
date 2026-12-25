//! A saved finding has little room, and a statement can have many queries, hours and plans. If they don't fit, the
//! finding lists fewer of them and says how many. Its amounts and shares stay as they are.
use crate::{
    query_family::recorded::list_at_most,
    refine::{RefinableFinding, append_summary_message},
};
use culprit_model::{
    NativeQueryIdentity, finding::FindingStatement, i18n::Message, message, workload::share::WorkMeasure,
};
use std::collections::HashMap;

/// Shorten the lists until the finding fits, or until only one query is left, without its plans.
pub fn make_room<F: RefinableFinding>(finding: &mut F, fits: &dyn Fn(&F) -> bool) {
    let Some(recorded) = finding.facts().recorded_statement.as_deref() else { return };
    let members = recorded.statement.members.iter();
    let plans: HashMap<_, _> = members.map(|member| (member.query.clone(), member.plans.len())).collect();
    while !fits(finding) {
        let recorded = finding.facts_mut().recorded_statement.as_deref_mut();
        if !recorded.is_some_and(|recorded| shorten(recorded, &plans)) {
            break;
        }
    }
    let listed = finding.facts().recorded_statement.as_deref().map(what_is_listed);
    listed.into_iter().flatten().for_each(|sentence| append_summary_message(finding, sentence));
}

/// The longest list loses half. `plans` says how many each query has. `false` when nothing is left to shorten.
fn shorten(recorded: &mut FindingStatement, plans: &HashMap<NativeQueryIdentity, usize>) -> bool {
    let queries = recorded.statement.members.len();
    let most_plans = recorded.statement.members.iter().map(|member| member.plans.len()).max().unwrap_or(0);
    if most_plans > 0 && most_plans >= queries {
        recorded.statement.members.iter_mut().for_each(|member| member.plans.truncate(most_plans / 2));
    } else if queries > 1 {
        let work = recorded.shares.first().map_or(WorkMeasure::Elapsed, |share| share.measure);
        list_at_most(queries / 2, &mut recorded.statement, work);
    } else {
        return false;
    }
    let listed = recorded.statement.members.iter();
    let left_out: usize = listed.map(|member| plans[&member.query] - member.plans.len()).sum();
    recorded.omitted_plans = left_out.try_into().unwrap_or(u32::MAX);
    true
}

fn what_is_listed(recorded: &FindingStatement) -> Vec<Message> {
    let listed = recorded.statement.members.len();
    let queries = recorded
        .statement
        .omitted
        .as_ref()
        .map(|rest| message!("check.work_share.room.queries", n = listed, count = listed + rest.members as usize));
    let left_out = recorded.omitted_plans;
    let plans = (left_out > 0).then(|| message!("check.work_share.room.plans", n = left_out));
    queries.into_iter().chain(plans).collect()
}

#[cfg(test)]
mod tests;
