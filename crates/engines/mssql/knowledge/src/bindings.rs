//! Publish the declarations this engine owns. Referenced types have their own writers.

use crate::backup_history::{
    BackupHistoryEntry, BackupHistoryReport, MssqlAzureSqlBackup, MssqlBackupFlags, MssqlBackupHistoryObservation,
    MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupLsns, MssqlBackupRecord, MssqlBackupSoftware,
    MssqlBackupType, MssqlMsdbBackup,
};
use crate::catalog::MssqlCatalogAvailability;
use crate::columnstore_rowgroups::{
    ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport, MssqlColumnstoreRowgroup, MssqlColumnstoreTarget,
};
use crate::configured_log_rates::{ConfiguredLogRateEntry, ConfiguredLogRateReport, ConfiguredLogRateScope};
use crate::dataset::MssqlDataset;
use crate::memory_failures::{
    MemoryFailureJsonDocument, MemoryFailureJsonQualification, MemoryFailureSnapshot, MssqlOutOfMemoryObservation,
};
use crate::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use crate::replication::hyperscale::{MssqlHyperscaleReplica, MssqlReplicationScope};
use crate::resources::hyperscale_log_components::{
    HyperscaleLogComponent, HyperscaleLogComponentEntry, HyperscaleLogComponentReport,
};
use crate::resources::log_rates::{ConfiguredLogRateLimits, ConfiguredLogRateRead};
use crate::resources::managed_instance::report::{
    ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
};
use crate::resources::managed_instance::{
    MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceLayout, MssqlManagedInstanceResourceSample,
};
use crate::source_read::{MssqlQuestion, SharedResourceReadScope};
use ts_rs::{Config, TS};

#[test]
fn export_engine_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_MSSQL_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::plan_cache::definitions::MssqlCachedDefinition::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlCachedPayload::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlModuleParameters::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlParameterContextProof::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlRelationalInputBinding::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlRelationalInputProof::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlRetainedPlanDefinition::export(&config).unwrap();
    crate::request_work::memory::ExecutionGrantObservation::<()>::export(&config).unwrap();
    crate::request_work::memory::ExecutionGrantQueue::export(&config).unwrap();
    crate::request_work::memory::ExecutionGrantResourceObservation::export(&config).unwrap();
    crate::request_work::memory::ExecutionGrantState::export(&config).unwrap();
    crate::request_work::memory::GrantStatementRelationship::export(&config).unwrap();
    crate::request_work::memory::MssqlStoredTempdbDataLimits::export(&config).unwrap();
    crate::request_work::memory::MssqlWorkloadGroupTempdbObservation::export(&config).unwrap();
    crate::request_work::memory::RequestGrantAssociation::export(&config).unwrap();
    crate::request_work::memory::RequestMemorySnapshot::<()>::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestCheck::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestContext::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestState::export(&config).unwrap();
    crate::request_work::task_space::TaskSpaceIdentity::export(&config).unwrap();
    crate::request_work::task_space::TaskSpaceObservation::<()>::export(&config).unwrap();
    crate::request_work::task_space::TaskSpaceSnapshot::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerRequest::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerStarvationPoint::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerBinding::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerTask::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerWait::export(&config).unwrap();
    crate::request_work::workers::WorkerContribution::export(&config).unwrap();
    crate::request_work::workers::WorkerContributionKind::export(&config).unwrap();
    crate::request_work::workers::WorkerBlockingContribution::<()>::export(&config).unwrap();
    crate::request_work::workers::WorkerStarvationEvidence::<()>::export(&config).unwrap();
    crate::request_work::compiler::CompilerWaiterObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::MappedPageTarget::export(&config).unwrap();
    crate::request_work::page_waits::MssqlPageTaskWait::export(&config).unwrap();
    crate::request_work::page_waits::PageHeaderFacts::export(&config).unwrap();
    crate::request_work::page_waits::PageIndexOperationRelation::export(&config).unwrap();
    crate::request_work::page_waits::PageIndexOperations::export(&config).unwrap();
    crate::request_work::page_waits::PageTargetIdentityBasis::export(&config).unwrap();
    crate::request_work::page_waits::PageTargetScope::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitAddress::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitObject::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitRecheck::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitRelation::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitRequestState::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitResolution::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitTargetKind::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitSnapshot::<()>::export(&config).unwrap();
    crate::resources::readable_history::MssqlReadableResourceHistory::export(&config).unwrap();
    crate::resources::readable_history::MssqlReadableResourceLimitation::export(&config).unwrap();
    crate::resources::readable_history::MssqlResourceReplicaRole::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestPlan::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestWork::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestWorkObservation::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadWork::<()>::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadInterval::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadPoint::export(&config).unwrap();
    crate::resources::session_read::NativeReadOwnerBinding::export(&config).unwrap();
    crate::resources::session_read::NativeReadSettlement::export(&config).unwrap();
    crate::resources::session_read::NativeReadWorkIssue::export(&config).unwrap();
    crate::resources::session_read::NativeReadWorkState::export(&config).unwrap();
    crate::resources::session_read::NativeSessionIntervalSummary::export(&config).unwrap();
    crate::resources::session_read::NativeSessionReadSummary::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentJobActivity::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentJob::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentStep::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentHistory::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentContextBound::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentSession::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentService::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentContext::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentObject::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentAccess::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentCapability::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentAvailability::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentVisibility::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentMetadataRecheck::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentJobsMetadata::export(&config).unwrap();
    crate::query_store::compilation::MssqlCompilationStage::export(&config).unwrap();
    crate::query_store::compilation::MssqlCompilationTimings::export(&config).unwrap();
    crate::query_store::compilation::MssqlQueryCompilation::export(&config).unwrap();
    crate::plan_cache::grants::StatementGrantStatistics::export(&config).unwrap();
    crate::plan_cache::memory::CacheEntryMemoryFocus::export(&config).unwrap();
    crate::plan_cache::memory::CacheEntryStatement::export(&config).unwrap();
    crate::plan_cache::memory::CacheKeyAttribute::export(&config).unwrap();
    crate::plan_cache::memory::MssqlCacheEntryMemory::export(&config).unwrap();
    crate::plan_cache::runtime::CachedStatementIdentity::export(&config).unwrap();
    crate::plan_cache::runtime::CachedStatementContext::export(&config).unwrap();
    crate::plan_cache::runtime::CachedRuntimeMetric::export(&config).unwrap();
    crate::plan_cache::runtime::CachedCounterDistribution::export(&config).unwrap();
    crate::plan_cache::runtime::CachedStatementRuntime::export(&config).unwrap();
    crate::resources::pool::MssqlPoolCurrentAuthority::export(&config).unwrap();
    crate::resources::pool::MssqlPoolCurrentPoint::export(&config).unwrap();
    crate::resources::pool::MssqlPoolNativeMember::export(&config).unwrap();
    crate::resources::pool::MssqlPoolNativeLimitation::export(&config).unwrap();
    crate::resources::pool::MssqlPoolNativeScope::export(&config).unwrap();
    crate::resources::pool::MssqlPoolNativeAuthority::export(&config).unwrap();
    crate::resources::pool::settings::MssqlPoolSettingsMembership::export(&config).unwrap();
    crate::resources::pool::settings::MssqlPoolSettingsPoint::export(&config).unwrap();
    crate::resources::performance::PerformanceCounterFamily::export(&config).unwrap();
    crate::resources::performance::MssqlResourceGovernorCounterContext::export(&config).unwrap();
    crate::resources::performance::MssqlResourceGovernorCounterKind::export(&config).unwrap();
    crate::resources::files::MssqlDatabaseFile::export(&config).unwrap();
    crate::resources::files::StorageFileSizeBasis::export(&config).unwrap();
    crate::workload_advice::originals::NativeTuningRecommendation::export(&config).unwrap();
    crate::workload_advice::originals::NativeForcedPlan::export(&config).unwrap();
    crate::workload_advice::originals::NativeQueryHint::export(&config).unwrap();
    crate::workload_advice::originals::TuningPlanStatistics::export(&config).unwrap();
    crate::catalog::database_properties::DatabasePropertiesObservation::export(&config).unwrap();
    crate::catalog::database_properties::DatabasePropertiesRead::export(&config).unwrap();
    crate::catalog::database_properties::DatabasePropertyCode::export(&config).unwrap();
    crate::catalog::database_properties::DatabasePropertyCodeKind::export(&config).unwrap();
    crate::catalog::database_properties::DatabasePropertyState::export(&config).unwrap();
    crate::catalog::database_properties::MssqlDatabaseReplicaRole::export(&config).unwrap();
    crate::catalog::database_properties::MssqlDatabaseReplicaRoleSource::export(&config).unwrap();
    crate::catalog::database_properties::MssqlDatabaseReplicaRoleUnavailable::export(&config).unwrap();
    crate::resources::instance::MssqlInstanceResourceObservation::export(&config).unwrap();
    crate::resources::instance::MssqlInstanceSchedulerPoint::export(&config).unwrap();
    crate::resources::instance::MssqlInstanceMemoryPoint::export(&config).unwrap();
    crate::resources::instance::MssqlPendingIoPoint::export(&config).unwrap();
    crate::resources::instance::MssqlIoWaitPoint::export(&config).unwrap();
    crate::resources::instance::InstanceResourceRead::export(&config).unwrap();
    crate::facts::MssqlFact::<
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
        (),
    >::export(&config)
    .unwrap();
    crate::catalog::check_constraints::MssqlCheckConstraint::export(&config).unwrap();
    crate::catalog::columns::MssqlColumnDefinition::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKeyAction::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKeyColumn::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKey::export(&config).unwrap();
    crate::catalog::index_operations::MssqlIndexIdentity::export(&config).unwrap();
    crate::catalog::index_operations::MssqlIndexCounter::export(&config).unwrap();
    crate::catalog::index_operations::MssqlIndexOperations::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexUsageCounters::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexUsage::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexSnapshot::export(&config).unwrap();
    crate::catalog::indexes::MssqlStoredIndexOptions::export(&config).unwrap();
    crate::catalog::indexes::MssqlPartitionCompression::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexConfiguration::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexParentKind::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexedViewCatalog::export(&config).unwrap();
    crate::catalog::indexes::MssqlColumnstoreColumn::export(&config).unwrap();
    crate::catalog::indexes::MssqlColumnstoreConfiguration::export(&config).unwrap();
    crate::catalog::missing_indexes::MssqlMissingIndexSnapshot::export(&config).unwrap();
    crate::catalog::objects::MssqlCatalogObject::export(&config).unwrap();
    crate::catalog::partitions::MssqlPartitionBoundary::export(&config).unwrap();
    crate::catalog::statistics::MssqlStatisticsSnapshot::export(&config).unwrap();
    crate::catalog::tables::MssqlTableSizeSource::export(&config).unwrap();
    crate::catalog::tables::MssqlTableSnapshot::export(&config).unwrap();
    crate::catalog::tables::MssqlTableTemporalConfiguration::export(&config).unwrap();
    crate::catalog::tables::MssqlFullTextChangeTracking::export(&config).unwrap();
    crate::catalog::tables::MssqlFullTextIndex::export(&config).unwrap();
    crate::catalog::tables::MssqlTableFullText::export(&config).unwrap();
    crate::catalog::tables::MssqlTableStorageConfiguration::export(&config).unwrap();
    crate::catalog::triggers::MssqlDmlTrigger::export(&config).unwrap();
    crate::catalog::defaults::DefaultGenerator::export(&config).unwrap();
    crate::catalog::projection::MssqlIndexExt::export(&config).unwrap();
    crate::catalog::projection::MssqlTableExt::export(&config).unwrap();
    crate::operations::queues::QueueKind::export(&config).unwrap();
    crate::operations::queues::QueueSample::export(&config).unwrap();
    crate::operations::transactions::MssqlCleanupTransaction::export(&config).unwrap();
    crate::operations::transactions::MssqlCleanupHorizon::export(&config).unwrap();
    crate::operations::persistent_versions::MssqlVersionCleanupSweep::export(&config).unwrap();
    crate::operations::persistent_versions::MssqlPersistentVersionStore::export(&config).unwrap();
    crate::operations::table_memory::MssqlTableMemoryMetadata::export(&config).unwrap();
    crate::operations::table_memory::MssqlTableMemory::export(&config).unwrap();
    crate::operations::full_text_populations::MssqlFullTextPopulationMetadata::export(&config).unwrap();
    crate::operations::full_text_populations::MssqlFullTextPopulationTarget::export(&config).unwrap();
    crate::operations::full_text_populations::MssqlFullTextPopulation::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcPermission::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcStatus::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcScanSession::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcError::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcData::export(&config).unwrap();
    crate::operations::cdc::MssqlCdcObservation::export(&config).unwrap();
    crate::operations::change_feed::MssqlChangeFeedAvailability::export(&config).unwrap();
    crate::operations::change_feed::MssqlChangeFeedScanSession::export(&config).unwrap();
    crate::operations::change_feed::MssqlChangeFeedError::export(&config).unwrap();
    crate::operations::change_feed::MssqlChangeFeedData::export(&config).unwrap();
    crate::operations::change_feed::MssqlChangeFeedObservation::export(&config).unwrap();
    BackupHistoryEntry::export(&config).unwrap();
    BackupHistoryReport::export(&config).unwrap();
    MssqlAzureSqlBackup::export(&config).unwrap();
    MssqlBackupFlags::export(&config).unwrap();
    MssqlBackupHistoryObservation::export(&config).unwrap();
    MssqlBackupHistoryProfile::export(&config).unwrap();
    MssqlBackupHistoryScope::export(&config).unwrap();
    MssqlBackupLsns::export(&config).unwrap();
    MssqlBackupRecord::export(&config).unwrap();
    MssqlBackupSoftware::export(&config).unwrap();
    MssqlBackupType::export(&config).unwrap();
    MssqlMsdbBackup::export(&config).unwrap();
    ColumnstoreRowgroupEntry::export(&config).unwrap();
    ColumnstoreRowgroupReport::export(&config).unwrap();
    MssqlColumnstoreRowgroup::export(&config).unwrap();
    MssqlColumnstoreTarget::export(&config).unwrap();
    ConfiguredLogRateEntry::export(&config).unwrap();
    ConfiguredLogRateLimits::export(&config).unwrap();
    ConfiguredLogRateRead::export(&config).unwrap();
    ConfiguredLogRateReport::export(&config).unwrap();
    ConfiguredLogRateScope::export(&config).unwrap();
    HyperscaleLogComponent::export(&config).unwrap();
    HyperscaleLogComponentEntry::export(&config).unwrap();
    HyperscaleLogComponentReport::export(&config).unwrap();
    MemoryFailureJsonDocument::export(&config).unwrap();
    MemoryFailureJsonQualification::export(&config).unwrap();
    MemoryFailureSnapshot::export(&config).unwrap();
    MssqlOutOfMemoryObservation::export(&config).unwrap();
    MssqlDataset::export(&config).unwrap();
    MssqlQuestion::export(&config).unwrap();
    SharedResourceReadScope::export(&config).unwrap();
    MssqlExtendedEventsSnapshot::export(&config).unwrap();
    ManagedInstanceResourceField::export(&config).unwrap();
    ManagedInstanceResourceInterval::export(&config).unwrap();
    ManagedInstanceResourceReport::export(&config).unwrap();
    MssqlCatalogAvailability::export(&config).unwrap();
    MssqlHyperscaleReplica::export(&config).unwrap();
    MssqlManagedInstanceResourceHistory::export(&config).unwrap();
    MssqlManagedInstanceResourceLayout::export(&config).unwrap();
    MssqlManagedInstanceResourceSample::export(&config).unwrap();
    MssqlReplicationScope::export(&config).unwrap();
}
