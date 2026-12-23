use super::*;
use crate::resources::test_support::FakeRead;
use crate::telemetry::frozen::tests::{Scripted, scripted};
use culprit_mssql_knowledge::operations::reads::current::{OperationalRequest, pool::is_pool};

pub(super) type NativeOperational = Scripted<OperationalRequest>;

fn recipe(subject: &CollectionSubject) -> &'static str {
    match subject {
        CollectionSubject::Database => "mssql.operational",
        pool if is_pool(pool) => "mssql.pool-operational",
        _ => "mssql.shared-operational",
    }
}
pub(super) fn native_budget(subject: &CollectionSubject, caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bounded(recipe(subject), caller)
}
pub(super) fn operational(
    io: FakeRead,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
) -> Result<NativeOperational> {
    scripted(recipe(subject), io, OperationalRequest, subject, caller, None)
}
