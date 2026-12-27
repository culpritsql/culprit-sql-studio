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
use culprit_check_kit::recorded_statement::{FoundQueries, RecordedName, RecordedPlan, SeenRunning};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, NativeValue, UtcInstant,
    derived_diagnosis::DerivedPlanLink,
};
use culprit_mssql_portable::is_batch;
use culprit_protocol::activity::CodeContent;
use std::collections::BTreeMap;

const COMPILED_AT: &str = "initial_compile_at";
const CONTEXT: &str = "context_settings_id";
const PLAN_HASH: &str = "plan_hash";
/// Query Store's object for a statement of a batch.
const NO_OBJECT: &str = "0";

/// What Query Store calls the statement of a running request. `None` if SQL Server named none.
pub fn history_name(request: &MssqlRequestExecution) -> Option<NativeIdentity> {
    let name = request.statement_handle.as_ref()?.identity("sys.query_store_query_text.statement_sql_handle");
    let known = [(CONTEXT, &request.statement_context), (PLAN_HASH, &request.plan_hash)];
    Some(known.into_iter().fold(name, |name, (what, value)| match value {
        Some(value) => name.qualified(what, value.clone()),
        None => name,
    }))
}

/// All of `recorded` belong to the database that the statement ran in.
pub fn find(seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries {
    let object = seen.code.and_then(object_of);
    let stored: Vec<_> = recorded.iter().map(StoredStatement::of).collect();
    match_stored(&LiveStatement::of(seen, object.as_deref()), &stored, complete)
}

/// A plan that Query Store recorded isn't the one that ran unless their hashes agree.
pub fn plan_of<'p>(seen: &SeenRunning<'_>, plan: &'p NativePlanIdentity) -> RecordedPlan<'p> {
    let kept = |name: &str| plan.qualifiers.get(name).map(String::as_str);
    let ran = seen.history_name.and_then(|name| name.qualifiers.get(PLAN_HASH)).map(String::as_str);
    let is_same = ran.is_some() && ran == kept(PLAN_HASH) && compiled_by(&plan.qualifiers, seen.at);
    RecordedPlan {
        link: if is_same { DerivedPlanLink::Running } else { DerivedPlanLink::Historical },
        hash: kept(PLAN_HASH),
        compiled_at: kept(COMPILED_AT),
    }
}

/// The handle of the batch or module says it. `None` if this one doesn't.
fn object_of(code: &NativeIdentity) -> Option<String> {
    let place = decode_statement_identity(code)?;
    let Some(handle) = place.handle.for_the_server() else { return is_batch(code).then(|| NO_OBJECT.into()) };
    match mssql_request_code(handle, place.database)?.content {
        CodeContent::Batch { .. } => Some(NO_OBJECT.into()),
        CodeContent::Module { object, .. } => Some(object.id),
        CodeContent::Unknown => None,
    }
}

/// What one poll knows of a running statement. `None` is unknown and never says that there is none.
#[derive(Clone, Copy, Debug)]
struct LiveStatement<'a> {
    at: &'a UtcInstant,
    statement_handle: Option<&'a str>,
    /// The settings it was compiled with, as Query Store numbers them.
    context: Option<&'a str>,
    /// The procedure, trigger or function it belongs to, and `"0"` for a statement of a batch.
    object: Option<&'a str>,
    /// The handle of the whole batch or module.
    code_handle: Option<&'a str>,
    query_hash: Option<&'a str>,
}

impl<'a> LiveStatement<'a> {
    fn of(seen: &SeenRunning<'a>, object: Option<&'a str>) -> Self {
        Self {
            at: seen.at,
            statement_handle: seen.history_name.map(NativeIdentity::to_compare),
            context: seen.history_name.and_then(|name| name.qualifiers.get(CONTEXT)).map(String::as_str),
            object,
            code_handle: seen.code.map(NativeIdentity::to_compare),
            query_hash: seen.query_hash,
        }
    }
}

/// One query as a definition of Query Store names it.
#[derive(Clone, Copy, Debug)]
struct StoredStatement<'a> {
    identity: &'a NativeQueryIdentity,
    /// `None` if the read didn't ask.
    statement_handle: Option<&'a str>,
    /// `None` if the query belongs to every batch with this text.
    batch_handle: Option<&'a str>,
}

impl<'a> StoredStatement<'a> {
    fn of(recorded: &RecordedName<'a>) -> Self {
        let handle = |name: &str| recorded.context.get(name).map(NativeValue::to_compare);
        Self {
            identity: recorded.query,
            statement_handle: handle(STATEMENT_HANDLE),
            batch_handle: handle(BATCH_HANDLE),
        }
    }
}

enum Fit {
    Exact,
    Possible,
    Family,
}

/// All of `stored` belong to the database that the statement ran in. `all_read` says that they are every query that its
/// Query Store had then.
fn match_stored(live: &LiveStatement<'_>, stored: &[StoredStatement<'_>], all_read: bool) -> FoundQueries {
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
        ([only], []) => FoundQueries::Exact(*only),
        ([], []) if !family.is_empty() => FoundQueries::Family(family),
        ([], []) if all_read && (live.statement_handle.is_some() || live.query_hash.is_some()) => FoundQueries::NoMatch,
        ([], []) => FoundQueries::Unknown,
        ([], [_]) => FoundQueries::Family(possible),
        _ => FoundQueries::Several([exact, possible].concat()),
    }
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
