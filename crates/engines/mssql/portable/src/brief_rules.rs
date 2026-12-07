//! SQL Server syntax classification and wording rules contributed to portable agent briefs.

use culprit_model::finding::{BriefRules, FixStatementClass};
use culprit_model::key;

/// Metrics whose total wait time is rendered to the second under an hour.
pub const TOTAL_WAIT_METRICS: &[&str] =
    &[key!("check.last_page_insert.metric.time"), key!("check.lock_escalations.metric.time_waiting")];

fn classify_fix_statement(words: &[String]) -> Option<FixStatementClass> {
    let first = words.first().map(String::as_str)?;
    let word = |i: usize| words.get(i).map(String::as_str).unwrap_or_default();
    let has = |w: &str| words.iter().any(|x| x == w);
    let called = if matches!(first, "EXEC" | "EXECUTE") { word(1) } else { first };
    let procedure = called.rsplit('.').next().unwrap_or(called);
    if procedure.starts_with("SP_QUERY_STORE_") {
        return Some(FixStatementClass { plan_pin: true, ..Default::default() });
    }
    if procedure == "SP_CONFIGURE" || first == "RECONFIGURE" {
        return Some(FixStatementClass { setting: true, ..Default::default() });
    }
    if first == "ALTER" && word(1) == "DATABASE" && has("SET") {
        return Some(FixStatementClass { database_setting: true, ..Default::default() });
    }
    if procedure == "SP_UPDATESTATS" {
        return Some(FixStatementClass { upkeep: true, ..Default::default() });
    }
    if matches!(first, "CREATE" | "ALTER") && word(1) == "EVENT" && word(2) == "SESSION" {
        return Some(FixStatementClass {
            event_session: true,
            starts_diagnostic_session: first == "CREATE",
            ..Default::default()
        });
    }
    if (first == "ALTER" && word(1) == "INDEX" && (has("REBUILD") || has("REORGANIZE")))
        || (first == "UPDATE" && word(1) == "STATISTICS")
        || first == "DBCC"
    {
        return Some(FixStatementClass { upkeep: true, ..Default::default() });
    }
    if matches!(first, "CREATE" | "DROP" | "ALTER") && word(1) == "STATISTICS" {
        return Some(FixStatementClass { schema: true, ..Default::default() });
    }
    None
}

/// The statement a T-SQL `IF [NOT] EXISTS (…)` guard runs, without its condition; any other statement as it is.
/// Operates on already-lexed uppercase tokens so parentheses inside string literals or comments cannot close the guard.
fn unwrap_if_exists_guard(tokens: &[String]) -> &[String] {
    if tokens.first().map(String::as_str) != Some("IF") {
        return tokens;
    }
    let Some(open) = tokens.iter().position(|token| token == "(") else { return tokens };
    let mut depth = 0usize;
    for (offset, token) in tokens[open..].iter().enumerate() {
        match token.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return &tokens[open + offset + 1..];
                }
            }
            _ => {}
        }
    }
    tokens
}

pub const BRIEF_RULES: BriefRules = BriefRules {
    total_wait_metrics: TOTAL_WAIT_METRICS,
    classify_fix_statement,
    diagnostic_session_notice: Some(
        " If you start the optional diagnostic event session, remove it with the DROP statement supplied in the fix \
         when collection is complete.",
    ),
    database_setting_syntax: Some("ALTER DATABASE"),
    local_setting_syntax: None,
    role_setting_syntax: None,
    unwrap_guarded_tokens: unwrap_if_exists_guard,
    connection_close_upkeep_phrase: None,
    plan_pin_sentence: Some(
        "The fix's Query Store procedure runs against the database (Query Store keeps the plan it forces or the hint \
         it sets), not in the application's code: run it there.",
    ),
    concurrent_ddl_note: None,
};
