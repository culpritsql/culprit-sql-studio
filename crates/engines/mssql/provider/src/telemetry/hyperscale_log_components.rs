//! Observe the supported layout on the same connection before streaming and at EOF.
#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_mssql_knowledge::resources::hyperscale_log_components::COMPONENTS;
#[cfg(test)]
use culprit_mssql_knowledge::resources::hyperscale_log_components::{LAYOUT, Layout, read_layout};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::CollectionBudget;
#[cfg(test)]
pub(super) const STANDALONE_QUERY_COUNT: u32 = 8;

#[cfg(any(test, feature = "native-test-support"))]
pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.hyperscale-log-components", caller)
}

#[cfg(test)]
pub(super) mod tests;
