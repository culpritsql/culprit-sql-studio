use culprit_protocol::CollectionBudget;

pub fn budget() -> CollectionBudget {
    use crate::reads::{DeclaredRead, GroupReplication};
    (GroupReplication::READ.budget)()
}
pub fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}
