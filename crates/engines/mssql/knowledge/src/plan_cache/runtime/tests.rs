//! When two readings of the plan cache describe the same statement of the same plan.
use super::CachedStatementContext;
use crate::plan_cache::reads::{cached_statements, grants::fixture::row};

#[test]
fn another_plan_text_range_or_database_is_another_entry() {
    let mut context = cached_statements::context(&row()).unwrap();
    context.identity.plan_handle = "0x06ab".into();
    let mut spelled = context.clone();
    spelled.identity.plan_handle = "0x06AB".into();
    assert!(context.matches_locator(&spelled));
    type Change = fn(&mut CachedStatementContext);
    let changes: [(&str, Change); 5] = [
        ("plan", |other| other.identity.plan_handle = other.identity.sql_handle.clone()),
        ("text", |other| other.identity.sql_handle = other.identity.plan_handle.clone()),
        ("start", |other| other.identity.statement_start_bytes += 2),
        ("end", |other| other.identity.statement_end_bytes = 12),
        ("database", |other| other.database_id += 1),
    ];
    for (name, change) in changes {
        let mut other = context.clone();
        change(&mut other);
        assert!(other.is_valid(), "{name}");
        assert!(!context.matches_locator(&other), "{name}");
    }
}
