use culprit_model::plan::{PlanNode, PortablePlan};
use culprit_model::sql::identifier_parts;

pub const CHANGED_SINCE_CAPTURE: &str = "Columns changed since capture";
pub const LIMIT_ROWS: &str = "LIMIT rows (sample)";
pub const TABLE_INDEXES: &str = "Indexes on the table (catalog)";
pub const COST_THRESHOLD: &str = "Cost threshold for parallelism (server, now)";
pub const SERVER_MAXDOP: &str = "Max degree of parallelism (server, now)";
pub const DATABASE_MAXDOP: &str = "MAXDOP (database, now)";
pub const TABLE_GONE: &str = "Table not in the catalog";

pub fn catalog_table_matches(object: &str, schema: &str, table: &str) -> bool {
    if object.eq_ignore_ascii_case(&format!("{schema}.{table}")) || object.eq_ignore_ascii_case(table) {
        return true;
    }
    let Some(parts) = identifier_parts(object) else { return false };
    match parts.as_slice() {
        [name] => name.eq_ignore_ascii_case(table),
        [s, name] => s.eq_ignore_ascii_case(schema) && name.eq_ignore_ascii_case(table),
        _ => false,
    }
}

pub(super) fn table_indexes(n: &PlanNode) -> Option<Vec<culprit_model::plan::PlanIndexColumns>> {
    n.facts().table_indexes.clone()
}

pub(super) fn updates_statistics(plan: &PortablePlan) -> bool {
    plan.facts().statistics_maintenance.is_some()
}
