//! Explicit current page targets: native acquisition is identical to scans, while FrozenSource owns delivery.
use crate::read::ReadSession;
use culprit_protocol::CollectionBudget;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::request_work::page_waits::budget::bounded_budget(requested),
    )
}
pub fn holder_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::page_targets::holders::bounded_budget(requested),
    )
}
pub fn writer_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::request_work::page_waits::budget::writer_budget(requested),
    )
}
pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::request_work::page_waits::budget::focused_budget(requested),
    )
}

#[cfg(test)]
mod tests;
