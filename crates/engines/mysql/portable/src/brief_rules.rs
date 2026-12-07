//! MySQL and MariaDB syntax classification and wording rules contributed to portable agent briefs.

use culprit_model::finding::{BriefRules, FixStatementClass};
use culprit_model::key;

/// Metrics whose total wait time is rendered to the second under an hour.
pub const TOTAL_WAIT_METRICS: &[&str] = &[key!("check.row_lock_waits.metric.time")];

fn classify_fix_statement(words: &[String]) -> Option<FixStatementClass> {
    let first = words.first().map(String::as_str)?;
    let word = |i: usize| words.get(i).map(String::as_str).unwrap_or_default();
    if first == "SET" && (matches!(word(1), "PERSIST" | "PERSIST_ONLY" | "GLOBAL") || word(1).starts_with("@@GLOBAL")) {
        return Some(FixStatementClass { setting: true, ..Default::default() });
    }
    if matches!(first, "OPTIMIZE" | "ANALYZE") {
        return Some(FixStatementClass { upkeep: true, ..Default::default() });
    }
    None
}

pub const BRIEF_RULES: BriefRules = BriefRules {
    total_wait_metrics: TOTAL_WAIT_METRICS,
    classify_fix_statement,
    diagnostic_session_notice: |_| None,
    database_setting_syntax: None,
    local_setting_syntax: None,
    role_setting_syntax: None,
    unwrap_guarded_statement: |statement| statement,
    connection_close_upkeep_phrase: None,
    plan_pin_sentence: None,
    concurrent_ddl_note: None,
};
