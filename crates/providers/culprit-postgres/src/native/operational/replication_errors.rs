//! Replication error counts come from one database or subscription row. Keep its read clock and role alongside it.
use super::*;

pub(super) const CONFLICTS: &str = "pg_stat_database_conflicts";
pub(super) const SUBSCRIPTIONS: &str = "pg_stat_subscription_stats";

pub(super) fn subscription_values() -> String {
    // The native composite contains both error totals and their subscription-specific reset.
    format!("pg_catalog.to_jsonb(s) || {}", sampling_context())
}

pub(super) fn conflict_values(version: u32) -> String {
    // PostgreSQL 15+ cache and snapshot modes fetch the conflicts and the reset from the same DB statistics entry.
    // With uncached statistics the reset could change between the reads; retain the totals without that epoch.
    let reset = if version >= 150_000 {
        "CASE WHEN pg_catalog.current_setting('stats_fetch_consistency') IN ('cache','snapshot') THEN pg_catalog.pg_stat_get_db_stat_reset_time(s.datid) END"
    } else {
        // The pre-shared-memory statistics collector takes a stable snapshot on first use in this transaction.
        "pg_catalog.pg_stat_get_db_stat_reset_time(s.datid)"
    };
    format!("pg_catalog.to_jsonb(s) || {} || pg_catalog.jsonb_build_object('stats_reset',{reset})", sampling_context())
}

fn sampling_context() -> String {
    let observed = crate::native::iso("pg_catalog.clock_timestamp()");
    format!(
        "pg_catalog.jsonb_build_object('counter_observed_at',{observed},'in_recovery',pg_catalog.pg_is_in_recovery(),'counter_member',(SELECT member FROM counter_owner))"
    )
}

pub(super) fn retain_context(values: &Value, properties: &mut BTreeMap<String, String>) -> Result<()> {
    if let Some(member) = values.get("counter_member").filter(|v| !v.is_null()) {
        let field = |key: &str| member.get(key).and_then(Value::as_str).ok_or_else(invalid);
        let owner = crate::native::instance::endpoint(field("address")?, field("port")?, field("system_identifier")?)?;
        properties.insert("counter_member".into(), owner.telemetry_id()?);
    }
    if let Some(at) = values.get("counter_observed_at") {
        properties.insert("counter_observed_at".into(), canonical_time(at.as_str().ok_or_else(invalid)?)?);
    }
    if let Some(role) = values.get("in_recovery") {
        properties.insert("in_recovery".into(), role.as_bool().ok_or_else(invalid)?.to_string());
    }
    Ok(())
}

pub(super) fn is_subscription_counter(name: &str) -> bool {
    matches!(
        name,
        "apply_error_count"
            | "sync_error_count"
            | "confl_insert_exists"
            | "confl_update_origin_differs"
            | "confl_update_exists"
            | "confl_update_missing"
            | "confl_delete_origin_differs"
            | "confl_delete_missing"
            | "confl_multiple_unique_conflicts"
    )
}
