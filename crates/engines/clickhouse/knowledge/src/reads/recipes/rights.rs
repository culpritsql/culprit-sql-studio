//! What a login needs before ClickHouse answers a read. Each name lists the tables that the read asks.
//! The names come from the documentation. No read has run yet with a login that has exactly its declared right.
use culprit_model::error::DeclaredRight;

/// The health of the server and of its tables.
pub const HEALTH: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON system.asynchronous_insert_log + asynchronous_metric_log + databases + disks + distribution_queue + \
     merge_tree_settings + merges + metric_log + mutations + part_log + parts + query_log + query_views_log + \
     replicas + replicated_merge_tree_settings + replication_queue + tables",
)];
/// One execution that the query log has kept.
pub const RECORDED_EXECUTION: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON system.columns + databases + part_log + parts + query_log + query_metric_log",
)];
/// What runs now.
pub const PROCESSES: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON system.databases + processes")];
/// What a login needs besides if a row policy hides requests from it.
pub const EVERY_PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("ROW POLICY ON system.processes USING 1")];
/// What the server recorded about itself in the last minutes.
pub const NODE_HEALTH: &[DeclaredRight] =
    &[DeclaredRight::everywhere("SELECT ON system.asynchronous_metric_log + databases + metric_log")];
