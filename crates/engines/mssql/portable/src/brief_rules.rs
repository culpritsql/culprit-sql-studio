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
        return Some(FixStatementClass { event_session: true, ..Default::default() });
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
fn unwrap_if_exists_guard(statement: &str) -> &str {
    let trimmed = statement.trim_start();
    let is_if = trimmed.get(..3).is_some_and(|w| w.eq_ignore_ascii_case("if ") || w.eq_ignore_ascii_case("if\n"));
    let Some(open) = trimmed.find('(').filter(|_| is_if) else { return statement };
    let mut depth = 0;
    for (at, c) in trimmed[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &trimmed[open + at + 1..];
                }
            }
            _ => {}
        }
    }
    statement
}

fn diagnostic_session_notice(raw_sql: &str) -> Option<&'static str> {
    raw_sql.contains("CREATE EVENT SESSION").then_some(
        " If you start the optional diagnostic event session, remove it with the DROP statement supplied in the fix \
         when collection is complete.",
    )
}

pub const BRIEF_RULES: BriefRules = BriefRules {
    total_wait_metrics: TOTAL_WAIT_METRICS,
    classify_fix_statement,
    diagnostic_session_notice,
    database_setting_syntax: Some("ALTER DATABASE"),
    local_setting_syntax: None,
    role_setting_syntax: None,
    unwrap_guarded_statement: unwrap_if_exists_guard,
    connection_close_upkeep_phrase: None,
    plan_pin_sentence: Some(
        "The fix's Query Store procedure runs against the database (Query Store keeps the plan it forces or the hint \
         it sets), not in the application's code: run it there.",
    ),
    concurrent_ddl_note: None,
};
