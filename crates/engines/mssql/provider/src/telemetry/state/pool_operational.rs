//! Cap native work including connection setup.
use super::*;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
pub(super) use culprit_mssql_knowledge::operations::reads::current::pool::is_pool;
pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::POOL_OPERATIONAL, caller)
}
#[cfg(any(test, feature = "native-test-support"))]
mod archive_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use archive_fixture::pool_operational_fixture;
#[cfg(test)]
mod tests;
