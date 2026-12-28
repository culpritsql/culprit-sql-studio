//! Concrete SQL Server rows for the selected capture and activity unions.
pub use culprit_core::telemetry::*;

pub type CleanupSnapshot = culprit_mssql::operations::transactions::CleanupSnapshot<culprit_core::Observation>;
pub type CompilationSnapshot =
    culprit_mssql::query_store::compilation::capture::CompilationSnapshot<culprit_core::Observation>;
pub type CompilerAdmissionSnapshot =
    culprit_mssql::request_work::compiler::snapshot::CompilerAdmissionSnapshot<culprit_core::Observation>;
#[cfg(test)]
pub type CompilerWaiterObservation =
    culprit_mssql::request_work::compiler::CompilerWaiterObservation<ActivityObservation>;
pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;
pub type ExecutionGrantObservation =
    culprit_mssql::request_work::memory::ExecutionGrantObservation<ActivityObservation>;
pub type RequestMemorySnapshot = culprit_mssql::request_work::memory::RequestMemorySnapshot<ActivityObservation>;
pub type StatementGrantSnapshot = culprit_mssql::plan_cache::grants::StatementGrantSnapshot<CollectionDescription>;
pub type TaskSpaceSnapshot = culprit_mssql::request_work::task_space::TaskSpaceSnapshot<ActivityObservation>;
pub type MssqlReadableSecondaryRecoveryPoint = culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
    ActivityRequestFocus,
    culprit_mssql::replication::recovery::MssqlRecoveryEndpoint,
>;
pub type MssqlPrerequisite = culprit_mssql::source_read::MssqlPrerequisite<ActivityObservation>;
pub type CurrentExecutionPrerequisite = culprit_mssql::source_read::CurrentExecutionPrerequisite<ActivityObservation>;
pub type ActivityRequestMemoryFocusResult =
    culprit_mssql::request_work::memory::focused::ActivityRequestMemoryFocusResult<ActivityObservation>;
pub type MssqlAgentJobsSnapshot = culprit_mssql::agent_jobs::MssqlAgentJobsSnapshot<culprit_core::Observation>;

#[cfg(test)]
pub(super) use fixtures::*;

#[cfg(test)]
mod fixtures {
    use super::*;
    pub type MssqlCurrentExecutionProfilePoint =
        culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;
    pub type PageTaskHolderFocus =
        culprit_mssql::request_work::page_waits::focus::holders::PageTaskHolderFocus<ActivityObservation>;
    pub type PageTaskHolderObservation =
        culprit_mssql::request_work::page_waits::holders::PageTaskHolderObservation<ActivityObservation>;
    pub type PageWaitWriterFocus =
        culprit_mssql::request_work::page_waits::focus::writers::PageWaitWriterFocus<ActivityObservation>;
    pub type PageWaitWriterObservation =
        culprit_mssql::request_work::page_waits::writers::PageWaitWriterObservation<ActivityObservation>;
    pub type TaskSpaceObservation = culprit_mssql::request_work::task_space::TaskSpaceObservation<ActivityObservation>;
    pub type MssqlAnswer = culprit_mssql::source_read::MssqlAnswer;
    pub type ActivityCompilationAdmissionFocusResult =
        culprit_mssql::request_work::compiler::focus::ActivityCompilationAdmissionFocusResult<ActivityObservation>;
    pub type ActivityWaitFocusResult =
        culprit_mssql::request_work::page_waits::focus::ActivityWaitFocusResult<ActivityObservation>;
    pub type MssqlDiagnosticFocus =
        culprit_mssql::focused_recipe::diagnostic::MssqlDiagnosticFocus<ActivityObservation>;
    pub use culprit_mssql::diagnostic_signal::MssqlDiagnosticSignal;
    pub use culprit_mssql::resources::space::read::StorageRead;
}
