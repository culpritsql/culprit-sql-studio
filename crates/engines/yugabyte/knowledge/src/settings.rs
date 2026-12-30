//! The settings population admitted for this YSQL node.

use crate::family::settings::SettingsRead;

/// `shared_buffers` isn't here, because it changes nothing: tables, indexes and catalogs are in DocDB, which has a cache of
/// its own, and temporary tables use the memory of their session. Only the one row of a sequence goes through a shared
/// buffer, and it's read again each time.
/// <https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/postgres/src/backend/storage/buffer/bufmgr.c>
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

/// What this node is configured with. What a session or its login chose for itself is not part of that.
pub fn project_observation(
    row: &culprit_protocol::settings::SettingObservation,
) -> Option<culprit_model::catalog::Setting> {
    use culprit_model::MeasurementScope::{Node, Session};
    use culprit_protocol::settings::SettingNature;
    if !row.is_valid() || row.nature != SettingNature::Configuration || !matches!(row.scope, Node | Session) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_that_changes_nothing_on_this_server_isn_t_listed() {
        assert!(NAMES.contains(&"work_mem"), "sorts and hashes run in the sessions, as in PostgreSQL");
        assert!(!NAMES.contains(&"shared_buffers"), "nobody finds a table's rows there");
    }

    /// `yb_enable_cbo` can be set by any session, but only the node's configuration changes it for all of them.
    #[test]
    fn a_node_is_configured_with_what_its_own_configuration_says_and_not_with_the_choice_of_a_login() {
        let projected = |context: &str, source: &str| {
            let row = crate::family::settings::SettingRow {
                name: "yb_enable_cbo".into(),
                setting: Some("on".into()),
                unit: None,
                boot_value: None,
                source: Some(source.into()),
                context: context.into(),
                pending_restart: false,
            };
            project_observation(&row.into_observation(Some("node-1")).unwrap()).map(|setting| setting.scope)
        };
        assert_eq!(projected("postmaster", "configuration file").as_deref(), Some("node"));
        assert_eq!(projected("user", "configuration file").as_deref(), Some("session"));
        assert_eq!(projected("user", "user"), None);
        assert_eq!(projected("user", "client"), None);
    }
}
