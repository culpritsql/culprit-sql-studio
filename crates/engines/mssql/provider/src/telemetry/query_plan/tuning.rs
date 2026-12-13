//! The existing Tuning family owner has one finite profile on both eligible database routes.
use culprit_protocol::CollectionBudget;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::QUERY_TUNING, requested)
}

#[cfg(test)]
mod tests;
