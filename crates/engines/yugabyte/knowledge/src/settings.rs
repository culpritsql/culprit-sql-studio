//! The settings population admitted for this YSQL node.

use crate::family::settings::SettingsRead;

const NAMES: &[&str] = &[
    "yb_enable_cbo",
    "yb_enable_optimizer_statistics",
    "yb_bnl_batch_size",
    "yb_fetch_row_limit",
    "yb_fetch_size_limit",
    "yb_enable_expression_pushdown",
    "yb_enable_scalar_array_pushdown",
    "yb_enable_index_aggregate_pushdown",
    "yb_enable_base_scans_cost_model",
    "yb_enable_global_views",
    "yb_enable_pg_locks",
    "yb_locks_min_txn_age",
    "yb_enable_pg_stat_statements_docdb_metrics",
    "yb_enable_pg_stat_statements_rpc_stats",
    "work_mem",
    "statement_timeout",
    "lock_timeout",
    "default_statistics_target",
    "idle_in_transaction_session_timeout",
    "default_transaction_read_only",
    "max_connections",
    "plan_cache_mode",
    "pg_stat_statements.max",
    "pg_stat_statements.track",
    "pg_stat_statements.track_planning",
    "track_activities",
];
pub const READ: SettingsRead = SettingsRead::new(&[NAMES]);

pub fn recognizes_public_setting(scope: &str, name: &str) -> bool {
    matches!(scope, "node" | "YSQL node" | "session") && READ.names().any(|key| key == name)
}

/// Project the acquired pg_settings population for one named node. A session override is outside that scope.
pub fn project_node(
    rows: Vec<crate::family::settings::SettingRow>,
    node: &str,
) -> culprit_model::Result<Vec<culprit_model::catalog::Setting>> {
    use crate::family::settings::{namespace, project};
    use culprit_model::MeasurementScope;
    let namespace = namespace(Some(node));
    if !culprit_model::ids::valid_evidence_key(&namespace) && !rows.is_empty() {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let scope = row.scope(MeasurementScope::Node);
            project(
                &namespace,
                scope,
                &row.name,
                row.setting.as_deref(),
                row.unit.as_deref(),
                row.boot_value.as_deref(),
            )
            .filter(|_| scope == MeasurementScope::Node)
        })
        .collect())
}

/// Only a native node-level observation describes a shared server setting. A session override does not.
pub fn project_observation(
    row: &culprit_protocol::settings::SettingObservation,
) -> Option<culprit_model::catalog::Setting> {
    use culprit_protocol::settings::SettingNature;
    if !row.is_valid()
        || row.nature != SettingNature::Configuration
        || row.scope != culprit_model::MeasurementScope::Node
    {
        return None;
    }
    crate::family::settings::project(
        &row.namespace,
        row.scope,
        &row.name,
        row.value_in_use.as_deref().or(row.value.as_deref()),
        row.unit.as_deref(),
        row.default_value.as_deref(),
    )
}
