//! Looks in one read of the query history for the statement of somebody who took part in a case. The engine says which
//! recorded query can be the statement.
use super::*;
use culprit_check_kit::recorded_statement::{FoundQueries, RecordedName, RecordedStatements, SeenRunning};
use culprit_model::{NativeQueryIdentity, UtcInstant, sql::without_parameter_list};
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
) -> Option<FoundStatement> {
    let (at, database) = where_it_ran(participant, statement)?;
    if database != recorded.database {
        return None;
    }
    let seen = seen_running(statement, &at, database);
    let names =
        recorded.queries.iter().map(|(query, _)| RecordedName { query: &query.identity, context: &query.context });
    let several = |places: Vec<usize>| {
        let kept = &places[..places.len().min(MOST_QUERIES)];
        let queries = kept.iter().map(|&place| recorded.queries[place].0.identity.clone()).collect();
        let evidence = kept.iter().map(|&place| recorded.queries[place].1.clone()).collect();
        (queries, evidence, (places.len() - kept.len()) as u32)
    };
    let text = |places: &[usize]| same_text(places.iter().map(|&place| &recorded.queries[place].0.sql));
    let (history, text) = match engine.find(&seen, &names.collect::<Vec<_>>(), recorded.complete) {
        FoundQueries::Exact(place) => {
            (exact(engine, &seen, &recorded.queries[place], recorded), text(std::slice::from_ref(&place)))
        }
        FoundQueries::Several(places) => {
            let text = text(&places);
            let (queries, evidence, omitted_queries) = several(places);
            (History::Ambiguous { queries, omitted_queries, evidence }, text)
        }
        FoundQueries::Family(places) => {
            let text = text(&places);
            let (queries, evidence, omitted_queries) = several(places);
            (History::Family { queries, omitted_queries, evidence }, text)
        }
        FoundQueries::NoMatch => (History::NoMatch { captures: vec![recorded.capture.clone()] }, None),
        FoundQueries::Unknown => return None,
    };
    Some(FoundStatement { history, text })
}

/// Whether this is the statement that the server counts under this name.
pub(in crate::case) fn is_counted_as(
    counted: &NativeQueryIdentity,
    engine: &dyn RecordedStatements,
    participant: &DerivedParticipant,
    statement: &DerivedStatement,
) -> bool {
    let Some((at, database)) = where_it_ran(participant, statement) else { return false };
    let name = RecordedName { query: counted, context: &Default::default() };
    // The server counts others as well.
    engine.find(&seen_running(statement, &at, database), &[name], false) == FoundQueries::Exact(0)
}

/// The moment and the database in which a poll saw somebody run it.
fn where_it_ran<'p>(
    participant: &'p DerivedParticipant,
    statement: &DerivedStatement,
) -> Option<(UtcInstant, &'p str)> {
    let seen_at = statement.observed_at.as_deref()?;
    let sighting = participant.sightings.iter().find(|sighting| sighting.observed_at == seen_at)?;
    Some((UtcInstant::parse(seen_at).ok()?, sighting.database.as_deref()?))
}

fn seen_running<'s>(statement: &'s DerivedStatement, at: &'s UtcInstant, database: &'s str) -> SeenRunning<'s> {
    SeenRunning {
        at,
        database,
        history_name: statement.history_name.as_ref(),
        code: match &statement.identity {
            Some(DerivedStatementIdentity::Native(code)) => Some(code),
            _ => None,
        },
        query_hash: statement.query_hash.as_deref(),
    }
}

/// The text that all of them have. Masking has taken out the constants in which they can differ, and a server that lists the
/// parameters of a statement before it can do so in several ways.
fn same_text<'r>(mut texts: impl Iterator<Item = &'r DefinitionPayload>) -> Option<DefinitionPayload> {
    let statement = |sql: &'r DefinitionPayload| sql.whole_text().map(without_parameter_list);
    let (first, whole) = texts.next().and_then(|first| Some((statement(first)?, first)))?;
    let is_same = texts.all(|other| statement(other) == Some(first));
    is_same.then(|| match whole.whole_text() == Some(first) {
        true => whole.clone(),
        false => DefinitionPayload::from_redacted_text(first.to_owned()),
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
