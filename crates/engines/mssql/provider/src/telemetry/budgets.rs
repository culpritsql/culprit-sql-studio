//! SQL Server native acquisition allowances used by the installed recipe catalog.
pub use super::activity::bounded_budget as activity;
pub use super::backup_history::bounded_budget as backup_history;
pub use super::blocking::bounded_budget as blocking;
pub use super::cache_entry_memory::bounded_budget as cache_entry_memory;
pub use super::change_capture::bounded_budget as change_capture;
pub use super::cleanup::bounded_budget as cleanup;
pub use super::columnstore_rowgroups::bounded_budget as columnstore_rowgroups;
pub use super::compiler_admission::focused_budget as compiler_admission;
pub use super::counter_capture::memory_failure_budget as memory_failure;
pub use super::current_execution_profile::bounded_budget as current_execution_profile;
pub use super::current_request_work::bounded_budget as current_request_work;
pub use super::events::database_budget as database_deadlocks;
pub use super::events::shared_budget as shared_deadlocks;
pub use super::full_text_populations::bounded_budget as full_text_populations;
pub use super::hyperscale_log_components::bounded_budget as hyperscale_log_components;
pub use super::page_waits::bounded_budget as page_waits;
pub use super::page_waits::focused_budget as focused_page_waits;
pub use super::page_waits::holder_budget as page_holders;
pub use super::page_waits::writer_budget as page_writers;
pub use super::query_plan::tuning_budget as query_tuning;
pub use super::readable_secondary_recovery::bounded_budget as readable_secondary_recovery;
pub use super::replication::bounded_budget as replication;
pub use super::request_memory::bounded_budget as request_memory;
pub use super::state::operational_budget as operational;
pub use super::state::pool_operational_budget as pool_operational;
pub use super::streamed::catalog_budget as catalog;
pub use super::table_memory::bounded_budget as table_memory;
pub use super::task_space::bounded_budget as task_space;
pub use super::worker_starvation::bounded_budget as worker_starvation;
pub use crate::jobs::collection_budget as agent_jobs;
pub use crate::native_failures::collection_budget as extended_events;
pub use culprit_mssql_knowledge::local_point::database_counter_budget as local_point;
pub use culprit_mssql_knowledge::plan_cache::reads::capture::retained_definitions::bounded_budget as retained_definitions;
pub use culprit_mssql_knowledge::query_store::reads::compilation::bounded_budget as compilation;
pub use culprit_mssql_knowledge::resources::counter_capture::wait_budget as pool_current;
pub use culprit_mssql_knowledge::resources::counter_capture::wait_budget as wait_counter;

use culprit_mssql_knowledge::{local_point::LocalPoint, resources::processor_capture::ProcessorRead};
use culprit_protocol::CollectionBudget;

pub fn process_cpu(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::ProcessCpu.budget(caller)
}
pub fn numa_nodes(caller: &CollectionBudget) -> CollectionBudget {
    ProcessorRead::NumaNodes.budget(caller)
}
pub fn suspect_pages(caller: &CollectionBudget) -> CollectionBudget {
    LocalPoint::SuspectPages.budget(caller)
}

/// Reserve the same session SET charge as the reader before allocating a source query.
pub fn after_setup(
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<culprit_protocol::CollectionBudget> {
    crate::read::ReadSession::budget_after_setup(budget)
}
