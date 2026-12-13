//! Explanations over an authenticated resource capture retain the native rows once, without creating a database.

#[cfg(test)]
export_bindings!(
    CollectedBackupHistoryAnalysis,
    CollectedTableTemporalAnalysis,
    CollectedTableFullTextAnalysis,
    CollectedStorageAnalysis,
    CollectedSessionCensusAnalysis,
    CollectedDatabasePropertiesAnalysis,
    CollectedBlockingAnalysis,
    CollectedCleanupAnalysis,
    CollectedRetainedFailureAnalysis,
    CollectedMemoryParticipantsAnalysis,
    CollectedPageWaitAnalysis,
    CollectedPageWaitWriterAnalysis,
    CollectedPageTaskHolderAnalysis,
    CollectedStatementWorkAnalysis,
    CollectedStatementGrantAnalysis,
    CollectedCacheEntryMemoryAnalysis,
    CollectedTaskSpaceAnalysis,
    CollectedRuntimeDistributionAnalysis,
    CollectedCompilationAnalysis,
    CollectedCompilerAdmissionAnalysis,
    CollectedMaintenanceAnalysis,
    CollectedMaintenanceProgressAnalysis,
    CollectedMaintenanceBlockingAnalysis,
    CollectedCurrentRequestWorkAnalysis,
    CollectedReplicationAnalysis,
    CollectedConnectionOutcomeAnalysis,
    CollectedConfiguredLogRateAnalysis,
    CollectedTuningAnalysis,
    CollectedJobsAnalysis,
    CollectedCompletedSpillAnalysis,
    CollectedCounterRatioAnalysis,
    CollectedWaitCounterAnalysis,
    CollectedMemoryClerkAnalysis,
    CollectedHyperscaleLogComponentAnalysis,
    CollectedPerformanceCounterAnalysis,
    CollectedInstanceResourceAnalysis,
    CollectedTempdbMetadataMemoryAnalysis,
    CollectedCdcAnalysis,
    CollectedColumnstoreRowgroupAnalysis,
    CollectedSuspectPageHistoryAnalysis,
    CollectedTableMemoryAnalysis,
    CollectedGroupReplicationAnalysis,
    CollectedGaleraAnalysis,
    CollectedFullTextPopulationAnalysis,
    CollectedPoolSettingsAnalysis,
    CollectedManagedInstanceResourceAnalysis,
    CollectedChangeFeedAnalysis,
    CollectedIndexConfigurationAnalysis,
    CollectedIndexedViewsAnalysis,
    CollectedIncidentHistoryAnalysis,
);

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedBackupHistoryAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql::backup_history::BackupHistoryReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedTableTemporalAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql_portable::reports::catalog::TableTemporalReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedTableFullTextAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql_portable::reports::catalog::TableFullTextReport>,
}

use crate::{RetainedFailureReport, StatementWorkReport, collected_analysis::CollectedEvidenceContext};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::request_work::page_waits::report::PageWaitReport;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_mysql_portable::reports::RuntimeDistributionReport;
use serde::Serialize;
use ts_rs::TS;

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedStorageAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::space::report::StorageReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedSessionCensusAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_protocol::reports::session_census_report::SessionCensusReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedDatabasePropertiesAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedBlockingAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<crate::BlockingReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCleanupAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_model::cleanup_report::CleanupReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedRetainedFailureAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: RetainedFailureReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMemoryParticipantsAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: MemoryParticipantsReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedPageWaitAnalysis {
    pub context: CollectedEvidenceContext,
    /// Optional original Activity evidence, retained once and independently from the later page lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_context: Option<CollectedEvidenceContext>,
    pub report: PageWaitReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedPageWaitWriterAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql::request_work::page_waits::report::writers::PageWaitWriterReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedPageTaskHolderAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedStatementWorkAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: StatementWorkReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedStatementGrantAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql_portable::reports::statements::StatementGrantReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCacheEntryMemoryAnalysis {
    pub context: CollectedEvidenceContext,
    pub baseline_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql_portable::reports::cache_memory::CacheEntryMemoryReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedTaskSpaceAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: TaskSpaceReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedRuntimeDistributionAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: RuntimeDistributionReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCompilationAnalysis {
    pub context: CollectedEvidenceContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub baseline_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql::query_store::compilation::report::CompilationReport,
    /// Independently authenticated original definitions. Neither its runtime interval nor its client read clocks
    /// replace the native compiler acquisition bounds or baseline receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCompilerAdmissionAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql_portable::reports::admission::CompilerAdmissionReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMaintenanceAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_protocol::maintenance::MaintenanceReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMaintenanceProgressAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: crate::MaintenanceProgressReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMaintenanceBlockingAnalysis {
    pub maintenance_context: CollectedEvidenceContext,
    pub blocking_context: CollectedEvidenceContext,
    pub report: crate::MaintenanceBlockingReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCurrentRequestWorkAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedReplicationAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_protocol::reports::replication_report::ReplicationReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedConnectionOutcomeAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedConfiguredLogRateAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::configured_log_rates::ConfiguredLogRateReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedTuningAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql_portable::reports::tuning::TuningReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedJobsAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: crate::JobsReport,
    pub section: culprit_model::JobsSection<culprit_model::JobEntryRow>,
}

/// Each source keeps its own authenticated capture, clocks, read work and warehouse gaps.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCompletedSpillAnalysis {
    pub context: CollectedEvidenceContext,
    pub definition_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCounterRatioAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_mssql_portable::reports::performance::CounterRatioReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedWaitCounterAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: culprit_protocol::reports::wait_counter_report::WaitCounterReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMemoryClerkAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::memory_clerks::report::MemoryClerkReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedHyperscaleLogComponentAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponentReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedPerformanceCounterAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::performance::report::PerformanceCounterReport>,
}

/// An independent original shared-instance point; no selected-database pressure or current-owner inference.
#[derive(serde::Serialize, ts_rs::TS, Clone, Debug)]
pub struct CollectedInstanceResourceAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::instance::report::InstanceResourceReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedTempdbMetadataMemoryAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCdcAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::operations::cdc::CdcReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedColumnstoreRowgroupAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::columnstore_rowgroups::ColumnstoreRowgroupReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedSuspectPageHistoryAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_model::GenericSection>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedTableMemoryAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mssql::operations::table_memory::TableMemoryReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedGroupReplicationAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedGaleraAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: Box<culprit_mysql_knowledge::replication_reports::galera::GaleraReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedFullTextPopulationAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedPoolSettingsAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql::resources::pool::settings::report::PoolSettingsReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedManagedInstanceResourceAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedChangeFeedAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql::operations::change_feed::ChangeFeedReport>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedIndexConfigurationAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<crate::IndexConfigurationReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedIndexedViewsAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport>,
}

#[derive(Clone, Debug, serde::Serialize, ts_rs::TS)]
pub struct CollectedIncidentHistoryAnalysis {
    pub context: crate::collected_analysis::CollectedEvidenceContext,
    pub report: Box<culprit_protocol::reports::incident_history_report::IncidentHistoryReport>,
}
