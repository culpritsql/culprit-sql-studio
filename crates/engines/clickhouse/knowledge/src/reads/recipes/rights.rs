//! What a login needs before ClickHouse answers a read. Each name lists the tables that the read asks.
//! The names come from the documentation. No read has run yet with a login that has exactly its declared right.
use culprit_model::error::DeclaredRight;
use std::collections::BTreeSet;

/// The health of the server and of its tables.
pub const HEALTH: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON system.asynchronous_insert_log + asynchronous_metric_log + databases + disks + distribution_queue + \
     merges + metric_log + mutations + part_log + parts + query_log + query_views_log + replicas + \
     replication_queue + tables",
)];
/// One execution that the query log has kept.
pub const RECORDED_EXECUTION: &[DeclaredRight] = &[DeclaredRight::everywhere(
    "SELECT ON system.columns + databases + part_log + parts + query_log + query_metric_log",
)];
/// What runs now.
pub const PROCESSES: &[DeclaredRight] = &[DeclaredRight::everywhere("SELECT ON system.databases + processes")];
/// What the server recorded about itself in the last minutes.
pub const NODE_HEALTH: &[DeclaredRight] =
    &[DeclaredRight::everywhere("SELECT ON system.asynchronous_metric_log + databases + metric_log")];

/// The right to read every table that these statements ask, for one source of a larger read.
pub(crate) fn to_read(statements: &[&str]) -> String {
    let words = statements
        .iter()
        .flat_map(|sql| sql.split(|letter: char| !(letter.is_alphanumeric() || "._".contains(letter))));
    // A column can follow its table.
    let tables: BTreeSet<_> = words.filter_map(|word| word.strip_prefix("system.")?.split('.').next()).collect();
    format!("SELECT ON system.{}", tables.into_iter().collect::<Vec<_>>().join(" + "))
}
