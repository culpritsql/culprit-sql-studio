//! A finite guarded route over the existing native Settings query and shared snapshot lifecycle.
use super::native;
use culprit_protocol::CollectionBudget;

const MAX_SETTINGS_QUERIES: u32 = 6; // SET1 +metadata/member2 +allowlist1 +metadata/member2.

pub fn data_limits(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    let rows = native::settings::capture_rows();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(rows);
    budget.page_rows = budget.page_rows.min(rows);
    budget.max_queries = budget.max_queries.min(MAX_SETTINGS_QUERIES);
    budget
}
