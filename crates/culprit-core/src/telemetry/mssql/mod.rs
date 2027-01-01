//! SQL Server telemetry observations, catalog definitions, and operational snapshots.

#[cfg(test)]
mod azure_replica_state;
#[cfg(test)]
mod backup_history {
    pub(crate) mod tests;
}
#[cfg(test)]
mod cached_definitions {
    mod cached_definitions_tests;
    mod hints_tests;
    mod parameter_context;
    mod relational_inputs;
    mod retained_tests;
    mod type_schema;
}
#[cfg(test)]
mod cached_runtime_read {
    mod tests;
}
#[cfg(test)]
mod change_capture;
mod cleanup;
#[cfg(test)]
mod columnstore_rowgroups {
    mod tests;
}
mod compilation;
pub(in crate::telemetry) mod compiler_admission;
#[cfg(test)]
mod configured_log_rates {
    mod tests;
}
mod current_execution_profile;
#[cfg(test)]
mod database_properties {
    mod tests;
}
#[cfg(test)]
mod full_text_populations {
    mod report_tests;
    mod tests;
}
#[cfg(test)]
mod hyperscale_replicas;
#[cfg(test)]
mod indexes;
#[cfg(test)]
mod memory_failures;
mod page_waits;
#[cfg(test)]
mod pool_current {
    mod tests;
}
pub(in crate::telemetry) mod request_resources;
#[cfg(test)]
mod suspect_pages {
    mod tests;
}
#[cfg(test)]
mod table_memory {
    mod report_tests;
    mod tests;
}
#[cfg(test)]
mod worker_starvation {
    mod tests;
}

pub use cleanup::CleanupSnapshot;
pub use compilation::CompilationSnapshot;
pub use compiler_admission::{CompilerAdmissionSnapshot, CompilerWaiterObservation};
pub use current_execution_profile::MssqlCurrentExecutionProfilePoint;
pub use page_waits::{
    MssqlPageTaskHolder, PageTaskHolderFocus, PageWaitObservation, PageWaitSnapshot, PageWaitWriterCandidate,
    PageWaitWriterFocus, PageWaitWriterObservation,
};
pub use request_resources::{ExecutionGrantObservation, RequestMemorySnapshot};

mod grants;
pub use grants::StatementGrantSnapshot;

#[cfg(test)]
mod wait_counter_snapshot {
    mod tests;
}

pub type CachedRuntimeRead =
    culprit_mssql::plan_cache::runtime::read::CachedRuntimeRead<super::CollectionDescription, crate::Observation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<super::ActivityObservation>;
pub use culprit_mssql::diagnostic_signal::{MssqlDiagnosticSignal, WaitingRequest};
pub use culprit_mssql::resources::space::read::StorageRead;
pub type TaskSpaceObservation =
    culprit_mssql::request_work::task_space::TaskSpaceObservation<super::ActivityObservation>;
pub type TaskSpaceSnapshot = culprit_mssql::request_work::task_space::TaskSpaceSnapshot<super::ActivityObservation>;
pub type MssqlReadableSecondaryRecoveryPoint = culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
    super::ActivityRequestFocus,
    culprit_mssql::replication::recovery::MssqlRecoveryEndpoint,
>;
pub type MssqlAnswer = culprit_mssql::source_read::MssqlAnswer;
pub type MssqlPrerequisite = culprit_mssql::source_read::MssqlPrerequisite<super::ActivityObservation>;
pub type ActivityCompilationAdmissionFocusResult =
    culprit_mssql::request_work::compiler::focus::ActivityCompilationAdmissionFocusResult<super::ActivityObservation>;
pub type ActivityRequestMemoryFocusResult =
    culprit_mssql::request_work::memory::focused::ActivityRequestMemoryFocusResult<super::ActivityObservation>;
pub type ActivityWaitFocusResult =
    culprit_mssql::request_work::page_waits::focus::ActivityWaitFocusResult<super::ActivityObservation>;
pub use super::focus::mssql::MssqlDiagnosticFocus;
pub use super::jobs::mssql::MssqlAgentJobsSnapshot;

mod storage_tests;
mod task_space_tests;
