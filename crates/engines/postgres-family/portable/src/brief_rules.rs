//! PostgreSQL-family syntax classification and wording rules contributed to portable agent briefs.

use culprit_model::finding::{BriefRules, FixStatementClass};

fn classify_fix_statement(words: &[String]) -> Option<FixStatementClass> {
    let first = words.first().map(String::as_str)?;
    let word = |i: usize| words.get(i).map(String::as_str).unwrap_or_default();
    let has = |w: &str| words.iter().any(|x| x == w);
    if first == "SELECT" && matches!(word(1), "PG_RELOAD_CONF" | "PG_CATALOG.PG_RELOAD_CONF") {
        return Some(FixStatementClass { setting: true, ..Default::default() });
    }
    if first == "SET" && word(1) == "LOCAL" {
        return Some(FixStatementClass { local: true, ..Default::default() });
    }
    if first == "ALTER" && word(1) == "SYSTEM" {
        return Some(FixStatementClass { setting: true, ..Default::default() });
    }
    if first == "ALTER" && word(1) == "DATABASE" && has("SET") {
        return Some(FixStatementClass { database_setting: true, ..Default::default() });
    }
    if first == "ALTER" && matches!(word(1), "ROLE" | "USER") && has("SET") {
        return Some(FixStatementClass { role_setting: true, ..Default::default() });
    }
    if matches!(first, "VACUUM" | "REINDEX" | "CLUSTER" | "ANALYZE") {
        return Some(FixStatementClass { upkeep: true, ..Default::default() });
    }
    if matches!(first, "CREATE" | "DROP" | "ALTER") && has("INDEX") && has("CONCURRENTLY") {
        return Some(FixStatementClass {
            schema: true,
            index: true,
            creates_index: first == "CREATE",
            non_transactional_ddl: true,
            ..Default::default()
        });
    }
    None
}

pub const BRIEF_RULES: BriefRules = BriefRules {
    total_wait_metrics: &[],
    classify_fix_statement,
    diagnostic_session_notice: |_| None,
    database_setting_syntax: Some("ALTER DATABASE"),
    local_setting_syntax: Some("SET LOCAL"),
    role_setting_syntax: Some("ALTER ROLE … SET"),
    unwrap_guarded_statement: |statement| statement,
    connection_close_upkeep_phrase: None,
    plan_pin_sentence: None,
    concurrent_ddl_note: Some(
        " `CONCURRENTLY` can't run inside a transaction, and most migration tools wrap each migration in one: run \
         this one without it (Rails `disable_ddl_transaction!`, Django `atomic = False`, a non-transactional Flyway \
         migration).",
    ),
};
