//! A scan area owns its sources, evidence requirements and coverage outcomes.

pub mod jobs;
pub mod native_failures;
pub mod operations;
fn activity<S: crate::scan::ScanSessions>(
    sessions: &S,
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<crate::activity::reads::held::ActivityReader<S::Session>> {
    use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
    budget.validate()?;
    let io = sessions.open(budget.clone());
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let (host, port) = sessions.endpoint();
    Ok(ActivityReader::new(io, options, host.to_owned(), port))
}
