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
