//! What a login needs before ClickHouse answers a read. Each name lists the system tables that the read asks.
//!
//! ClickHouse lets every login ask `system.databases`, `tables` and `columns`, and shows only what the login may see. Then
//! the right is one to see the application's objects. Without it the other lists of parts and queues are empty too, and no
//! error says so. Each name was tried on 23.8 and 26.8 with a login that had nothing else. The merges and the replicas
//! had no rows there with any right, so for these two it's only known that the server lets such a login ask.
use culprit_model::error::DeclaredRight;

/// The health of the server and of its tables.
pub const HEALTH: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SHOW TABLES + SELECT ON system.asynchronous_insert_log + asynchronous_metric_log + disks + distribution_queue + \
     merge_tree_settings + merges + metric_log + mutations + part_log + parts + query_log + query_views_log + \
     replicas + replicated_merge_tree_settings + replication_queue",
)];
/// One execution that the query log has kept.
pub const RECORDED_EXECUTION: &[DeclaredRight] =
    &[DeclaredRight::everywhere("SHOW TABLES + SELECT ON system.part_log + parts + query_log + query_metric_log")];
/// What runs now.
pub const PROCESSES: &[DeclaredRight] = &[DeclaredRight::everywhere("SHOW DATABASES + SELECT ON system.processes")];
/// What a login needs besides if a row policy hides requests from it.
pub const EVERY_PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("ROW POLICY ON system.processes USING 1")];
/// What the server recorded about itself in the last minutes, and who was at work if it had a trouble.
pub const NODE_HEALTH: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SHOW DATABASES + SELECT ON system.asynchronous_metric_log + metric_log + processes + query_log",
)];
