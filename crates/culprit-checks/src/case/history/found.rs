//! Looks in one read of the query history for the statement of somebody who took part in a case. The engine says which
//! recorded query can be the statement.
use super::*;
use culprit_check_kit::recorded_statement::{FoundQueries, RecordedName, RecordedStatements, SeenRunning};
use culprit_model::UtcInstant;
use culprit_protocol::{
    derived_diagnosis::participants::DerivedStatementIdentity,
    query_definitions::{QueryDefinition, RecordedDefinitions},
};
use std::cmp::Reverse;

/// So many queries are listed. The others are counted.
const MOST_QUERIES: usize = 8;
const MOST_PLANS: usize = 8;

/// `None` if the two don't tell, and if the statement ran in another database, whose history has it.
pub fn find_in_history(
    engine: &dyn RecordedStatements,
    participant: &DerivedParticipant,
    statement: &DerivedStatement,
    recorded: &RecordedDefinitions<'_>,
) -> Option<History> {
    let seen_at = statement.observed_at.as_deref()?;
    let sighting = participant.sightings.iter().find(|sighting| sighting.observed_at == seen_at)?;
    if sighting.database.as_deref() != Some(recorded.database) {
        return None;
    }
    let at = UtcInstant::parse(seen_at).ok()?;
    let seen = SeenRunning {
        at: &at,
        database: recorded.database,
        history_name: statement.history_name.as_ref(),
        code: match &statement.identity {
            Some(DerivedStatementIdentity::Native(code)) => Some(code),
            _ => None,
        },
        query_hash: statement.query_hash.as_deref(),
    };
    let names =
        recorded.queries.iter().map(|(query, _)| RecordedName { query: &query.identity, context: &query.context });
    let several = |places: Vec<usize>| {
        let kept = &places[..places.len().min(MOST_QUERIES)];
        let queries = kept.iter().map(|&place| recorded.queries[place].0.identity.clone()).collect();
        let evidence = kept.iter().map(|&place| recorded.queries[place].1.clone()).collect();
        (queries, evidence, (places.len() - kept.len()) as u32)
    };
    Some(match engine.find(&seen, &names.collect::<Vec<_>>(), recorded.complete) {
        FoundQueries::Exact(place) => exact(engine, &seen, &recorded.queries[place], recorded),
        FoundQueries::Several(places) => {
            let (queries, evidence, omitted_queries) = several(places);
            History::Ambiguous { queries, omitted_queries, evidence }
        }
        FoundQueries::Family(places) => {
            let (queries, evidence, omitted_queries) = several(places);
            History::Family { queries, omitted_queries, evidence }
        }
        FoundQueries::NoMatch => History::NoMatch { captures: vec![recorded.capture.clone()] },
        FoundQueries::Unknown => return None,
    })
}

/// The plan that ran comes first, then the plan that was compiled last.
fn exact(
    engine: &dyn RecordedStatements,
    seen: &SeenRunning<'_>,
    (query, receipt): &(&QueryDefinition, DiagnosticEvidenceRef),
    recorded: &RecordedDefinitions<'_>,
) -> History {
    let of_query = recorded.plans.iter().filter(|(plan, _)| plan.identity.query == query.identity);
    let mut plans: Vec<_> = of_query
        .filter_map(|(plan, receipt)| Some((engine.plan_of(seen, &plan.identity)?, &plan.identity, receipt)))
        .collect();
    plans.sort_by_key(|(plan, ..)| (plan.link != DerivedPlanLink::Running, Reverse(plan.compiled_at)));
    plans.dedup_by(|(_, one, _), (_, other, _)| one == other);
    plans.truncate(MOST_PLANS);
    let evidence = std::iter::once(receipt).chain(plans.iter().map(|(_, _, receipt)| *receipt)).cloned().collect();
    let plans = plans.into_iter().map(|(plan, identity, _)| DerivedHistoryPlan {
        identity: identity.clone(),
        plan_hash: plan.hash.map(str::to_owned),
        link: plan.link,
    });
    History::Exact { query: query.identity.clone(), plans: plans.collect(), evidence }
}

#[cfg(test)]
mod tests;
