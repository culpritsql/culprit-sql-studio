//! A scan area owns its sources, evidence requirements and coverage outcomes.

pub mod cache_summary;
pub mod checked_reads;
pub mod compiler_gateways;
pub mod grants;
pub mod index_operations;
pub mod jobs;
pub mod memory_failures;
pub mod native_failures;
pub mod open_transactions;
pub mod operations;
pub mod page_waits;
pub mod pressure;
pub mod processors;
pub mod queues;
pub mod replication;
pub mod request_memory;
pub mod resource_counters;
pub mod settings;
pub mod task_space;
pub mod version_store;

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
