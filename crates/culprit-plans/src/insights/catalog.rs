use culprit_model::plan::{PlanNode, PortablePlan};

pub const CHANGED_SINCE_CAPTURE: &str = "Columns changed since capture";
pub const LIMIT_ROWS: &str = "LIMIT rows (sample)";
pub const TABLE_INDEXES: &str = "Indexes on the table (catalog)";
pub const COST_THRESHOLD: &str = "Cost threshold for parallelism (server, now)";
pub const SERVER_MAXDOP: &str = "Max degree of parallelism (server, now)";
pub const DATABASE_MAXDOP: &str = "MAXDOP (database, now)";
pub const TABLE_GONE: &str = "Table not in the catalog";

pub(super) fn table_indexes(n: &PlanNode) -> Option<Vec<culprit_model::plan::PlanIndexColumns>> {
    n.facts().table_indexes.clone()
}

pub(super) fn updates_statistics(plan: &PortablePlan) -> bool {
    plan.facts().statistics_maintenance.is_some()
}
