use culprit_protocol::CollectionBudget;

use crate::settings::MAX_ROWS as MAX_SETTINGS_ROWS;
const MAX_SETTINGS_QUERIES: u32 = 18; // Setup7 + initial native context5 + SHOW1 + final native context5.
const MAX_PAGE_BYTES: u32 = 64 * 1024;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_STATEMENT_MS: u32 = 1000;
const MAX_SOURCE_MS: u32 = 5000;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_SETTINGS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_SETTINGS_ROWS).min(budget.max_snapshot_rows);
    budget.page_bytes = budget.page_bytes.min(MAX_PAGE_BYTES);
    budget.total_bytes = budget.total_bytes.min(MAX_TOTAL_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
    budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
    budget.max_queries = budget.max_queries.min(MAX_SETTINGS_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(MAX_STATEMENT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(MAX_SOURCE_MS);
    budget
}

use crate::reads::native::metadata::Metadata;
use culprit_model::{Error, ErrorCode, Result};
pub fn verify_metadata(metadata: &Metadata, profile: Option<&dyn super::profile::CaptureProfile>) -> Result<()> {
    if !super::profile::supported(metadata.connection.flavor, &metadata.connection.version) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if let Some(profile) = profile {
        profile.verify_metadata(metadata)?;
    }
    Ok(())
}
