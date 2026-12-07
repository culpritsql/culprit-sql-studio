//! SQLite syntax classification and wording rules contributed to portable agent briefs.

use culprit_model::finding::{BriefRules, FixStatementClass};

fn classify_fix_statement(words: &[String]) -> Option<FixStatementClass> {
    let first = words.first().map(String::as_str)?;
    if matches!(first, "PRAGMA" | "ANALYZE") {
        return Some(FixStatementClass { upkeep: true, ..Default::default() });
    }
    None
}

pub const BRIEF_RULES: BriefRules = BriefRules {
    total_wait_metrics: &[],
    classify_fix_statement,
    diagnostic_session_notice: |_| None,
    database_setting_syntax: None,
    local_setting_syntax: None,
    role_setting_syntax: None,
    unwrap_guarded_statement: |statement| statement,
    connection_close_upkeep_phrase: Some(
        "a scheduled job, or where the application opens and closes its connections, which is where SQLite's \
         `PRAGMA optimize` belongs",
    ),
    plan_pin_sentence: None,
    concurrent_ddl_note: None,
};
