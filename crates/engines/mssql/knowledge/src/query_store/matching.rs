//! Which query of Query Store a running request was running.
//!
//! Query Store keeps one query for each statement text, and tells the queries of one text apart by their settings, their
//! object and, for temporary tables, their batch. The query hash is weaker: statements that differ in a constant share it.
use super::identity::{query_store_query_identity_is_complete, query_store_query_incarnation_key};
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, UtcInstant, derived_diagnosis::DerivedPlanLink};
use std::collections::BTreeMap;

/// What one poll knows of a running statement. `None` is unknown and never says that there is none.
#[derive(Clone, Copy, Debug)]
pub struct LiveStatement<'a> {
    /// [`query_store_database_namespace`](super::identity::query_store_database_namespace) of the database it ran in.
    pub namespace: &'a str,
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

/// One query as a definition of Query Store names it.
#[derive(Clone, Copy, Debug)]
pub struct StoredStatement<'a> {
    pub namespace: &'a str,
    pub identity: &'a NativeQueryIdentity,
    /// `None` if the read didn't ask.
    pub statement_handle: Option<&'a str>,
    /// `None` if the query belongs to every batch with this text.
    pub batch_handle: Option<&'a str>,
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

/// `all_read` says that `stored` has every query that this database's Query Store had then.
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
    let same = plan_hash.is_some_and(|hash| plan.qualifiers.get("plan_hash").is_some_and(|stored| stored == hash));
    let existed = compiled_by(&plan.qualifiers, live.at);
    if same && existed { DerivedPlanLink::Running } else { DerivedPlanLink::Historical }
}

/// Several reads can have brought the same query. Their last one counts.
fn distinct(live: &LiveStatement<'_>, stored: &[StoredStatement<'_>]) -> Vec<usize> {
    let mut queries = BTreeMap::new();
    for (at, one) in stored.iter().enumerate() {
        let is_candidate = one.namespace == live.namespace
            && query_store_query_identity_is_complete(one.identity)
            && compiled_by(&one.identity.qualifiers, live.at);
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
    let first = qualifiers.get("initial_compile_at").and_then(|first| UtcInstant::parse(first).ok());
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
        agree(live.context, recorded("context_settings_id")),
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
