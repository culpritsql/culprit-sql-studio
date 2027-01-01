use crate::capture_recipes::DECLARED;
use std::collections::{BTreeMap, BTreeSet};

/// What a statement can also have, and would lose if the view with the counters is too slow or refused.
const TEXTS_AND_PLANS: [&str; 6] = [
    "dm_exec_sql_text(",
    "dm_exec_text_query_plan(",
    "dm_exec_query_plan(",
    "dm_exec_query_plan_stats(",
    "dm_exec_query_statistics_xml(",
    "@bodies",
];

/// These may read the counters together with a text or a plan. Each has the reason why nothing would be left without them.
const ASK_THE_CACHE_ITSELF: [(&str, &str); 5] = [
    ("mssql.cache-entry-memory", "an entry counts only with a statement that this view still lists"),
    ("mssql.cached-definitions", "its rows are what this view lists"),
    ("mssql.cached-runtime", "its rows are the counters of this view"),
    ("mssql.retained-plans", "its rows are what this view lists"),
    ("mssql.statement-grants", "its rows are the counters of this view"),
];

/// A new read that isn't on the list has to ask for the counters in a statement of its own and to use [`why_missing`].
///
/// [`why_missing`]: super::why_missing
#[test]
fn whoever_has_a_text_or_a_plan_asks_for_the_finished_runs_in_a_statement_of_their_own() {
    let has_both = |sql: &String| {
        sql.contains("sys.dm_exec_query_stats") && TEXTS_AND_PLANS.iter().any(|text_or_plan| sql.contains(text_or_plan))
    };
    let found = DECLARED.iter().filter(|read| read.statements().iter().any(has_both)).map(|read| read.id);
    let known = BTreeMap::from(ASK_THE_CACHE_ITSELF);
    assert_eq!(found.collect::<BTreeSet<_>>(), known.into_keys().collect::<BTreeSet<_>>());
}
