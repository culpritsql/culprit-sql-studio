use culprit_protocol::CollectionBudget;

// Existing seven setup statements + three native three-query contexts + one fixed SHOW status query.
pub fn budget() -> CollectionBudget {
    use crate::reads::{DeclaredRead, Galera};
    (Galera::READ.budget)()
}
pub fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}
