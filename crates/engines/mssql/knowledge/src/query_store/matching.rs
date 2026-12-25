//! Which query of Query Store a running request was running.
//!
//! Query Store keeps one query for each statement text, and tells the queries of one text apart by their settings, their
//! object and, for temporary tables, their batch. The query hash is weaker: statements that differ in a constant share it.
use super::{
    definitions::{BATCH_HANDLE, STATEMENT_HANDLE},
    identity::{query_store_query_identity_is_complete, query_store_query_incarnation_key},
};
use crate::{
    activity::session_context::MssqlRequestExecution,
    request_work::{decode_statement_identity, mssql_request_code},
};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, UtcInstant, derived_diagnosis::DerivedPlanLink,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::CodeContent,
    derived_diagnosis::participants::{
        DerivedHistoryMatch, DerivedHistoryPlan, DerivedParticipant, DerivedStatement, DerivedStatementIdentity,
    },
    query_definitions::{QueryDefinition, RecordedDefinitions},
};
use std::{cmp::Reverse, collections::BTreeMap};

const COMPILED_AT: &str = "initial_compile_at";
const CONTEXT: &str = "context_settings_id";
const PLAN_HASH: &str = "plan_hash";
/// Query Store's object for a statement of a batch.
const NO_OBJECT: &str = "0";
const MAX_QUERIES: usize = 8;
const MAX_PLANS: usize = 8;

/// What Query Store calls the statement of a running request. `None` if SQL Server named none.
pub fn history_name(request: &MssqlRequestExecution) -> Option<NativeIdentity> {
    let name = NativeIdentity::new(request.statement_handle.clone()?)
        .qualified("native_object", "sys.query_store_query_text.statement_sql_handle");
    let known = [(CONTEXT, &request.statement_context), (PLAN_HASH, &request.plan_hash)];
    Some(known.into_iter().fold(name, |name, (what, value)| match value {
        Some(value) => name.qualified(what, value.clone()),
        None => name,
    }))
}

/// Looks for the statement of a participant in one read of Query Store. `None` if they don't tell, and if it ran in
/// another database, whose Query Store has it.
pub fn find_in_history(
    participant: &DerivedParticipant,
    statement: &DerivedStatement,
    recorded: &RecordedDefinitions<'_>,
) -> Option<DerivedHistoryMatch> {
    let seen_at = statement.observed_at.as_deref()?;
    let sighting = participant.sightings.iter().find(|sighting| sighting.observed_at == seen_at)?;
    if sighting.database.as_deref() != Some(recorded.database) {
        return None;
    }
    let at = UtcInstant::parse(seen_at).ok()?;
    let object = object_of(statement);
    let live = LiveStatement::of(statement, &at, object.as_deref());
    let stored: Vec<_> = recorded.queries.iter().map(|(query, _)| StoredStatement::of(query)).collect();
    let several = |places: Vec<usize>| {
        let kept = &places[..places.len().min(MAX_QUERIES)];
        let queries = kept.iter().map(|&place| recorded.queries[place].0.identity.clone()).collect();
        let evidence = kept.iter().map(|&place| recorded.queries[place].1.clone()).collect();
        (queries, evidence, (places.len() - kept.len()) as u32)
    };
    match match_stored(&live, &stored, recorded.complete) {
        StoredMatch::Exact(place) => Some(exact(&live, statement, &recorded.queries[place], recorded)),
        StoredMatch::Several(places) => {
            let (queries, evidence, omitted_queries) = several(places);
            Some(DerivedHistoryMatch::Ambiguous { queries, omitted_queries, evidence })
        }
        StoredMatch::Family(places) => {
            let (queries, evidence, omitted_queries) = several(places);
            Some(DerivedHistoryMatch::Family { queries, omitted_queries, evidence })
        }
        StoredMatch::NoMatch => Some(DerivedHistoryMatch::NoMatch { captures: vec![recorded.capture.clone()] }),
        StoredMatch::Unknown => None,
    }
}

/// The plan that ran comes first, then the plan that was compiled last.
fn exact(
    live: &LiveStatement<'_>,
    statement: &DerivedStatement,
    (query, receipt): &(&QueryDefinition, DiagnosticEvidenceRef),
    recorded: &RecordedDefinitions<'_>,
) -> DerivedHistoryMatch {
    let ran = statement.history_name.as_ref().and_then(|name| name.qualifiers.get(PLAN_HASH)).map(String::as_str);
    let mut plans: Vec<_> = recorded
        .plans
        .iter()
        .filter(|(plan, _)| plan.identity.query == query.identity)
        .map(|(plan, receipt)| (plan_link(live, ran, &plan.identity), &plan.identity, receipt))
        .collect();
    plans.sort_by_key(|(link, plan, _)| {
        (*link != DerivedPlanLink::Running, Reverse(plan.qualifiers.get(COMPILED_AT).cloned()))
    });
    plans.dedup_by(|(_, one, _), (_, other, _)| one == other);
    plans.truncate(MAX_PLANS);
    let evidence = std::iter::once(receipt).chain(plans.iter().map(|(_, _, receipt)| *receipt)).cloned().collect();
    let plans = plans.into_iter().map(|(link, identity, _)| DerivedHistoryPlan {
        identity: identity.clone(),
        plan_hash: identity.qualifiers.get(PLAN_HASH).cloned(),
        link,
    });
    DerivedHistoryMatch::Exact { query: query.identity.clone(), plans: plans.collect(), evidence }
}

/// The handle of the batch or module says it. `None` if this one doesn't.
fn object_of(statement: &DerivedStatement) -> Option<String> {
    let Some(DerivedStatementIdentity::Native(identity)) = &statement.identity else { return None };
    let place = decode_statement_identity(identity)?;
    match mssql_request_code(place.handle, place.database)?.content {
        CodeContent::Batch { .. } => Some(NO_OBJECT.into()),
        CodeContent::Module { object, .. } => Some(object.id),
        CodeContent::Unknown => None,
    }
}

/// What one poll knows of a running statement. `None` is unknown and never says that there is none.
#[derive(Clone, Copy, Debug)]
pub struct LiveStatement<'a> {
    pub at: &'a UtcInstant,
    pub statement_handle: Option<&'a str>,
    /// The settings it was compiled with, as Query Store numbers them.
    pub context: Option<&'a str>,
    /// The procedure, trigger or function it belongs to, and `"0"` for a statement of a batch.
    pub object: Option<&'a str>,
    /// The handle of the whole batch or module.
    pub code_handle: Option<&'a str>,
    pub query_hash: Option<&'a str>,
}

impl<'a> LiveStatement<'a> {
    fn of(statement: &'a DerivedStatement, at: &'a UtcInstant, object: Option<&'a str>) -> Self {
        let name = statement.history_name.as_ref();
        let code_handle = match &statement.identity {
            Some(DerivedStatementIdentity::Native(identity)) => Some(identity.id.as_str()),
            _ => None,
        };
        Self {
            at,
            statement_handle: name.map(|name| name.id.as_str()),
            context: name.and_then(|name| name.qualifiers.get(CONTEXT)).map(String::as_str),
            object,
            code_handle,
            query_hash: statement.query_hash.as_deref(),
        }
    }
}

/// One query as a definition of Query Store names it.
#[derive(Clone, Copy, Debug)]
pub struct StoredStatement<'a> {
    pub identity: &'a NativeQueryIdentity,
    /// `None` if the read didn't ask.
    pub statement_handle: Option<&'a str>,
    /// `None` if the query belongs to every batch with this text.
    pub batch_handle: Option<&'a str>,
}

impl<'a> StoredStatement<'a> {
    fn of(query: &'a QueryDefinition) -> Self {
        let handle = |name: &str| query.context.get(name).map(String::as_str);
        Self {
            identity: &query.identity,
            statement_handle: handle(STATEMENT_HANDLE),
            batch_handle: handle(BATCH_HANDLE),
        }
    }
}

/// The places of the queries that fit, from the strongest match to the weakest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredMatch {
    Exact(usize),
    /// These have its text. Nothing says which one ran.
    Several(Vec<usize>),
    /// These have its hash, or its text with something else that differs or isn't known.
    Family(Vec<usize>),
    /// All queries of the database were read, and none is this statement.
    NoMatch,
    /// The poll or the read of Query Store lacks what a match needs.
    Unknown,
}

enum Fit {
    Exact,
    Possible,
    Family,
}

/// All of `stored` belong to the database that the statement ran in. `all_read` says that they are every query that its
/// Query Store had then.
pub fn match_stored(live: &LiveStatement<'_>, stored: &[StoredStatement<'_>], all_read: bool) -> StoredMatch {
    let (mut exact, mut possible, mut family) = (Vec::new(), Vec::new(), Vec::new());
    for at in distinct(live, stored) {
        match fit(live, &stored[at]) {
            Some(Fit::Exact) => exact.push(at),
            Some(Fit::Possible) => possible.push(at),
            Some(Fit::Family) => family.push(at),
            None => {}
        }
    }
    match (exact.as_slice(), possible.as_slice()) {
        ([only], []) => StoredMatch::Exact(*only),
        ([], []) if !family.is_empty() => StoredMatch::Family(family),
        ([], []) if all_read && (live.statement_handle.is_some() || live.query_hash.is_some()) => StoredMatch::NoMatch,
        ([], []) => StoredMatch::Unknown,
        ([], [_]) => StoredMatch::Family(possible),
        _ => StoredMatch::Several([exact, possible].concat()),
    }
}

/// The plan of an exact query. A plan that Query Store recorded isn't the one that ran unless their hashes agree.
pub fn plan_link(live: &LiveStatement<'_>, plan_hash: Option<&str>, plan: &NativePlanIdentity) -> DerivedPlanLink {
    let same = plan_hash.is_some_and(|hash| plan.qualifiers.get(PLAN_HASH).is_some_and(|stored| stored == hash));
    let existed = compiled_by(&plan.qualifiers, live.at);
    if same && existed { DerivedPlanLink::Running } else { DerivedPlanLink::Historical }
}

/// Several reads can have brought the same query. Their last one counts.
fn distinct(live: &LiveStatement<'_>, stored: &[StoredStatement<'_>]) -> Vec<usize> {
    let mut queries = BTreeMap::new();
    for (at, one) in stored.iter().enumerate() {
        let is_candidate =
            query_store_query_identity_is_complete(one.identity) && compiled_by(&one.identity.qualifiers, live.at);
        if is_candidate && let Ok(key) = query_store_query_incarnation_key(one.identity) {
            queries.insert(key, at);
        }
    }
    let mut places: Vec<_> = queries.into_values().collect();
    places.sort_unstable();
    places
}

/// Query Store numbers its queries anew after it was cleared, so one that was compiled later is another one.
fn compiled_by(qualifiers: &BTreeMap<String, String>, at: &UtcInstant) -> bool {
    let first = qualifiers.get(COMPILED_AT).and_then(|first| UtcInstant::parse(first).ok());
    first.is_some_and(|first| first <= *at)
}

fn fit(live: &LiveStatement<'_>, stored: &StoredStatement<'_>) -> Option<Fit> {
    let recorded = |name: &str| stored.identity.qualifiers.get(name).map(String::as_str);
    let same_hash = live.query_hash.is_some() && live.query_hash == recorded("query_hash");
    let by_hash = same_hash.then_some(Fit::Family);
    let (Some(text), Some(own)) = (stored.statement_handle, live.statement_handle) else { return by_hash };
    if text != own {
        return by_hash;
    }
    let agree = |live: Option<&str>, stored: Option<&str>| live.zip(stored).map(|(live, stored)| live == stored);
    let checks = [
        // Without a hash in the poll, the text itself is enough.
        Some(live.query_hash.is_none() || same_hash),
        agree(live.context, recorded(CONTEXT)),
        agree(live.object, recorded("object_id")),
        if stored.batch_handle.is_some() { agree(live.code_handle, stored.batch_handle) } else { Some(true) },
    ];
    Some(if checks.contains(&Some(false)) {
        Fit::Family
    } else if checks.contains(&None) {
        Fit::Possible
    } else {
        Fit::Exact
    })
}

#[cfg(test)]
mod tests;
