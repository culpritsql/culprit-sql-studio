//! Observe the supported layout on the same connection before streaming and at EOF.
#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_mssql_knowledge::resources::hyperscale_log_components::COMPONENTS;
#[cfg(test)]
use culprit_mssql_knowledge::resources::hyperscale_log_components::{LAYOUT, Layout, read_layout};
use culprit_protocol::CollectionBudget;
#[cfg(test)]
pub(super) const STANDALONE_QUERY_COUNT: u32 = 8;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::HYPERSCALE_LOG_COMPONENTS, caller)
}

#[cfg(test)]
pub(super) mod tests;
