//! Publish the declarations this engine owns. Referenced types have their own writers.
//!
//! A row of SQL Server's table of reads needs no line here. The table exports it with the types that it's made of.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use crate::backup_history::MssqlBackupHistoryObservation;
    use crate::columnstore_rowgroups::MssqlColumnstoreRowgroup;
    use crate::memory_failures::{
        MemoryFailureJsonDocument, MemoryFailureJsonQualification, MemoryFailureSnapshot, MssqlOutOfMemoryObservation,
    };
    use crate::plan_cache::runtime::CachedStatementLocator;
    use crate::replication::hyperscale::{MssqlHyperscaleReplica, MssqlReplicationScope};
    use crate::replication::recovery::{MssqlRecoveryEndpoint, MssqlRedoRequest};
    use crate::replication::samples::{
        AvailabilityGroupContext, AvailabilityReplicaContext, AvailabilityReplicaSample, GeoReplicationSample,
        MssqlAzureReplicaState, MssqlReplicaDatabaseProgress,
    };
    use crate::resources::hyperscale_log_components::HyperscaleLogComponent;
    use crate::resources::log_rates::{ConfiguredLogRateLimits, ConfiguredLogRateRead};
    use crate::resources::managed_instance::{MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample};
    use crate::source_read::execution_profile::{CurrentExecutionProfileAnswer, CurrentExecutionProfileReport};
    use crate::source_read::log_rate::{LogRateAnswer, LogRateLimit};
    use crate::source_read::named_statement::{
        EndedRun, MemoryRequests, NamedStatement, StatementShare, TemporaryShare,
    };
    use crate::source_read::output_grant::OutputGrantRetentionAnswer;
    use crate::source_read::query_compilation::{
        QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
    };
    use crate::source_read::recent_compilations::{RecentCompilation, RecentCompilationsAnswer};
    use crate::source_read::relational_input::{RelationalInputAnswer, RelationalInputGap, RelationalInputSelection};
    use crate::source_read::statement_definitions::{SelectedStatement, StatementDefinitionsAnswer};
    use crate::source_read::temporary::{
        TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism,
    };
    use crate::source_read::workers::WorkerStarvationAnswer;
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_MSSQL_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
    export_rows_of_reads(&config, directory.as_ref());
    crate::dataset::MssqlDataset::export(&config).unwrap();
    crate::diagnostic_incident::MssqlIncidentFamily::export(&config).unwrap();
    crate::own_reports::MssqlReport::export(&config).unwrap();
    crate::catalog::tables::MssqlTableIndexOperation::export(&config).unwrap();
    crate::own_reports::MssqlReportKind::export(&config).unwrap();
    crate::diagnostic_incident::MssqlDiagnosticIncident::export(&config).unwrap();
    crate::activity::locks::MssqlActivityLock::export(&config).unwrap();
    crate::activity::locks::MssqlBlockingSessionPoint::export(&config).unwrap();
    crate::activity::locks::MssqlLockTransaction::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockAvailability::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockBlocker::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockMode::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockPoint::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockResource::export(&config).unwrap();
    crate::activity::locks::MssqlObjectLockWaitEdge::export(&config).unwrap();
    crate::activity::session_context::MssqlSessionContext::export(&config).unwrap();
    crate::catalog::settings::MssqlSettingsFormat::export(&config).unwrap();
    crate::activity::session_context::MssqlRequestExecution::export(&config).unwrap();
    crate::activity::session_context::MssqlSessionTransaction::export(&config).unwrap();
    crate::activity::session_context::MssqlSessionTimeTokens::export(&config).unwrap();
    crate::activity::session_context::MssqlIdleSessionConnection::export(&config).unwrap();
    crate::operations::change_capture::ChangeCaptureReports::export(&config).unwrap();
    crate::plan_cache::retained::RetainedPlanProvenance::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlCachedDefinition::export(&config).unwrap();
    crate::plan_cache::definitions::FinishedRuns::export(&config).unwrap();
    crate::plan_cache::definitions::LastRun::export(&config).unwrap();
    crate::plan_cache::definitions::MssqlStatementPlan::export(&config).unwrap();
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
    crate::request_work::memory::MssqlStoredTempdbDataLimits::export(&config).unwrap();
    crate::request_work::memory::MssqlWorkloadGroupTempdbObservation::export(&config).unwrap();
    crate::request_work::memory::RequestGrantAssociation::export(&config).unwrap();
    crate::request_work::memory::RequestMemorySnapshot::<()>::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestCheck::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestContext::export(&config).unwrap();
    crate::request_work::task_space::TaskRequestState::export(&config).unwrap();
    crate::request_work::task_space::TaskSpaceObservation::<()>::export(&config).unwrap();
    crate::request_work::task_space::TaskSpaceSnapshot::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerRequest::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerStarvationPoint::<()>::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerBinding::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerTask::export(&config).unwrap();
    crate::request_work::workers::MssqlWorkerWait::export(&config).unwrap();
    crate::request_work::workers::RequestWorkers::export(&config).unwrap();
    crate::request_work::workers::WorkerContribution::export(&config).unwrap();
    crate::request_work::workers::WorkerContributionKind::export(&config).unwrap();
    crate::request_work::workers::WorkerBlockingContribution::<()>::export(&config).unwrap();
    crate::request_work::workers::WorkerStarvationEvidence::<()>::export(&config).unwrap();
    crate::request_work::workers::report::WorkerStarvationReport::export(&config).unwrap();
    crate::operations::compiler_receipts::CompilationAdmissionReport::export(&config).unwrap();
    crate::diagnostic_report::MssqlDiagnosticReport::export(&config).unwrap();
    crate::diagnostic_signal::MssqlDiagnosticSignal::export(&config).unwrap();
    crate::dataset::IncidentFamily::export(&config).unwrap();
    crate::diagnostic_signal::original::MssqlOriginalCondition::export(&config).unwrap();
    crate::request_work::compiler::CompilerWaiterObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::MssqlPageTaskWait::export(&config).unwrap();
    crate::request_work::page_waits::PageIndexOperationRelation::export(&config).unwrap();
    crate::request_work::page_waits::PageIndexOperations::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitAddress::export(&config).unwrap();
    crate::request_work::page_waits::PageReadOnce::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitRecheck::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitResolution::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::PageWaitSnapshot::<()>::export(&config).unwrap();
    crate::request_work::page_waits::holders::MssqlPageTaskHolder::<()>::export(&config).unwrap();
    crate::request_work::page_waits::holders::MssqlPageTaskHolderPoint::<()>::export(&config).unwrap();
    crate::request_work::page_waits::holders::PageTaskHolderObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::writers::MssqlPageWritePlanProof::export(&config).unwrap();
    crate::request_work::page_waits::writers::PageWaitWriterCandidate::<()>::export(&config).unwrap();
    crate::request_work::page_waits::writers::PageWaitWriterObservation::<()>::export(&config).unwrap();
    crate::request_work::page_waits::writers::PageWaitWriterRequest::export(&config).unwrap();
    crate::request_work::execution_profile::CurrentExecutionProfileEvidence::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionInputRows::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionInputRowsUnavailable::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionProfileAvailability::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionProfileNodeEvidence::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionProfileThreadEvidence::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionTaskContext::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionTaskWaitKind::export(&config).unwrap();
    crate::request_work::execution_profile::ExecutionThreadRange::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlCurrentExecutionProfilePoint::<()>::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionOperator::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionOperators::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionOperatorsUnavailable::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionProfiles::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionProfilesUnavailable::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlExecutionRelationalInputs::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlOperatorThreadCounters::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlOperatorThreadProfile::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlParallelExchangeWait::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlSelectedWorkerPoint::export(&config).unwrap();
    crate::request_work::execution_profile::MssqlSelectedWorkers::export(&config).unwrap();
    crate::request_work::execution_profile::OutputRowsSoFar::export(&config).unwrap();
    crate::request_work::execution_profile::ParallelOperatorContext::export(&config).unwrap();
    crate::request_work::execution_profile::ParallelOperatorContextGap::export(&config).unwrap();
    crate::request_work::execution_profile::ParallelOperatorObservation::export(&config).unwrap();
    crate::query_store::compilation::baseline::CompilationBaseline::export(&config).unwrap();
    crate::query_store::compilation::baseline::CompilationCounterPoint::export(&config).unwrap();
    crate::resources::readable_history::MssqlReadableResourceHistory::export(&config).unwrap();
    crate::resources::readable_history::MssqlReadableResourceLimitation::export(&config).unwrap();
    crate::resources::readable_history::MssqlResourceReplicaRole::export(&config).unwrap();
    crate::request_work::MssqlCurrentPlanUnavailable::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestPlan::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestWork::export(&config).unwrap();
    crate::request_work::original::MssqlCurrentRequestWorkObservation::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadWork::<()>::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadInterval::export(&config).unwrap();
    crate::resources::session_read::MssqlSessionReadPoint::export(&config).unwrap();
    crate::resources::session_read::NativeReadOwnerBinding::export(&config).unwrap();
    crate::resources::session_read::NativeReadWorkIssue::export(&config).unwrap();
    crate::resources::session_read::NativeReadWorkState::export(&config).unwrap();
    crate::resources::session_read::NativeSessionIntervalSummary::export(&config).unwrap();
    crate::resources::session_read::NativeSessionReadSummary::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentJobActivity::export(&config).unwrap();
    crate::agent_jobs::MssqlAgentJob::export(&config).unwrap();
    crate::agent_jobs::ReportedMssqlAgentStep::export(&config).unwrap();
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
    crate::agent_jobs::recorded::AgentRunIdentity::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentRunTime::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentRunDiagnostics::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentHistoryIdentity::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentActiveIdentity::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentActiveTime::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentHistoryTime::export(&config).unwrap();
    crate::agent_jobs::recorded::AgentExecutionDiagnostics::export(&config).unwrap();
    crate::query_store::compilation::CompileHistory::export(&config).unwrap();
    crate::query_store::compilation::MssqlCompilationStage::export(&config).unwrap();
    crate::query_store::compilation::MssqlCompilationTimings::export(&config).unwrap();
    crate::query_store::compilation::MssqlQueryCompilation::export(&config).unwrap();
    crate::plan_cache::grants::StatementGrantSnapshot::<()>::export(&config).unwrap();
    crate::plan_cache::memory::CacheEntryMemoryFocus::export(&config).unwrap();
    crate::plan_cache::memory::CacheEntryStatement::export(&config).unwrap();
    crate::plan_cache::memory::CacheKeyAttribute::export(&config).unwrap();
    crate::plan_cache::PlanCacheUse::export(&config).unwrap();
    crate::snapshot_facts::MssqlSnapshotFacts::export(&config).unwrap();
    crate::plan_cache::memory::MssqlCacheEntryMemory::export(&config).unwrap();
    crate::plan_cache::runtime::CachedStatementContext::export(&config).unwrap();
    crate::plan_cache::runtime::read::CachedRuntimeRead::<(), ()>::export(&config).unwrap();
    crate::plan_cache::runtime::read::CachedRuntimeReadOrigin::export(&config).unwrap();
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
    crate::resources::files::MssqlDatabaseFile::export(&config).unwrap();
    crate::resources::space::MssqlOperationalSpace::export(&config).unwrap();
    crate::resources::space::SpaceAllocation::export(&config).unwrap();
    crate::resources::space::SpaceAllocationKind::export(&config).unwrap();
    crate::resources::space::StoragePopulation::export(&config).unwrap();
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
    crate::activity::blocking::statements::BlockingStatements::<()>::export(&config).unwrap();
    crate::request_work::compiler::focus::ActivityCompilationAdmissionFocusResult::<()>::export(&config).unwrap();
    crate::request_work::memory::focused::ActivityRequestMemoryFocusResult::<()>::export(&config).unwrap();
    crate::request_work::page_waits::focus::ActivityWaitFocusResult::<()>::export(&config).unwrap();
    crate::request_work::page_waits::focus::writers::PageWaitWriterFocus::<()>::export(&config).unwrap();
    crate::request_work::page_waits::focus::holders::PageTaskHolderFocus::<()>::export(&config).unwrap();
    crate::query_store::compilation::capture::CompilationSnapshot::<()>::export(&config).unwrap();
    crate::request_work::compiler::snapshot::CompilerAdmissionSnapshot::<()>::export(&config).unwrap();
    crate::operations::transactions::CleanupSnapshot::<()>::export(&config).unwrap();
    crate::resources::space::read::StorageRead::export(&config).unwrap();
    crate::resources::space::read::StorageSample::export(&config).unwrap();
    crate::resources::space::read::StoragePoint::export(&config).unwrap();
    crate::operations::change_capture::history::RecordedChangeCaptureHistories::<()>::export(&config).unwrap();
    crate::resources::session_read::qualification::accounting::PhaseSessionWork::export(&config).unwrap();
    crate::resources::session_read::qualification::accounting::ReadPhaseAccounting::export(&config).unwrap();
    crate::resources::session_read::qualification::accounting::MssqlQualificationReadWork::export(&config).unwrap();
    crate::facts::MssqlFact::<(), (), ()>::export(&config).unwrap();
    crate::catalog::check_constraints::MssqlCheckConstraint::export(&config).unwrap();
    crate::catalog::columns::MssqlColumnDefinition::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKeyAction::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKeyColumn::export(&config).unwrap();
    crate::catalog::foreign_keys::MssqlForeignKey::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexSnapshot::export(&config).unwrap();
    crate::catalog::indexes::MssqlStoredIndexOptions::export(&config).unwrap();
    crate::catalog::indexes::MssqlPartitionCompression::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexConfiguration::export(&config).unwrap();
    crate::catalog::indexes::MssqlIndexedViewCatalog::export(&config).unwrap();
    crate::catalog::indexes::MssqlColumnstoreColumn::export(&config).unwrap();
    crate::catalog::indexes::MssqlColumnstoreConfiguration::export(&config).unwrap();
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
    crate::catalog::index_operations::contention::IndexContention::export(&config).unwrap();
    crate::catalog::index_operations::contention::IndexLockCounts::export(&config).unwrap();
    crate::catalog::index_operations::contention::IndexEscalationCounts::export(&config).unwrap();
    crate::catalog::index_operations::contention::history::ContentionBaseline::export(&config).unwrap();
    crate::catalog::index_operations::contention::history::EscalationBaseline::export(&config).unwrap();
    crate::catalog::projection::MssqlIndexExt::export(&config).unwrap();
    crate::catalog::projection::MssqlTableExt::export(&config).unwrap();
    crate::operations::queues::QueueKind::export(&config).unwrap();
    crate::operations::queues::QueueSample::export(&config).unwrap();
    crate::operations::transactions::MssqlCleanupTransaction::export(&config).unwrap();
    crate::operations::transactions::MssqlCleanupHorizon::export(&config).unwrap();
    crate::operations::persistent_versions::MssqlVersionCleanupSweep::export(&config).unwrap();
    crate::operations::persistent_versions::MssqlPersistentVersionStore::export(&config).unwrap();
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
    MssqlBackupHistoryObservation::export(&config).unwrap();
    MssqlColumnstoreRowgroup::export(&config).unwrap();
    ConfiguredLogRateLimits::export(&config).unwrap();
    ConfiguredLogRateRead::export(&config).unwrap();
    HyperscaleLogComponent::export(&config).unwrap();
    MemoryFailureJsonDocument::export(&config).unwrap();
    MemoryFailureJsonQualification::export(&config).unwrap();
    MemoryFailureSnapshot::export(&config).unwrap();
    MssqlOutOfMemoryObservation::export(&config).unwrap();
    crate::focused_recipe::diagnostic::MssqlDiagnosticFocus::<()>::export(&config).unwrap();
    crate::source_read::prerequisite::CurrentExecutionPrerequisite::<()>::export(&config).unwrap();
    crate::source_read::prerequisite::MssqlPrerequisite::<()>::export(&config).unwrap();
    crate::source_read::MssqlAnswer::export(&config).unwrap();
    CurrentExecutionProfileAnswer::export(&config).unwrap();
    CurrentExecutionProfileReport::export(&config).unwrap();
    RelationalInputAnswer::export(&config).unwrap();
    RelationalInputGap::export(&config).unwrap();
    RelationalInputSelection::export(&config).unwrap();
    OutputGrantRetentionAnswer::export(&config).unwrap();
    WorkerStarvationAnswer::export(&config).unwrap();
    QueryCompilationAnswer::export(&config).unwrap();
    QueryCompilationGap::export(&config).unwrap();
    QueryCompilationSelection::export(&config).unwrap();
    RecentCompilation::export(&config).unwrap();
    RecentCompilationsAnswer::export(&config).unwrap();
    CachedStatementLocator::export(&config).unwrap();
    SelectedStatement::export(&config).unwrap();
    EndedRun::export(&config).unwrap();
    MemoryRequests::export(&config).unwrap();
    NamedStatement::export(&config).unwrap();
    StatementShare::export(&config).unwrap();
    TemporaryShare::export(&config).unwrap();
    StatementDefinitionsAnswer::export(&config).unwrap();
    LogRateAnswer::export(&config).unwrap();
    LogRateLimit::export(&config).unwrap();
    TemporaryResourceAnswer::export(&config).unwrap();
    TemporaryResourceContribution::export(&config).unwrap();
    TemporaryResourceMechanism::export(&config).unwrap();
    MssqlHyperscaleReplica::export(&config).unwrap();
    AvailabilityGroupContext::export(&config).unwrap();
    AvailabilityReplicaContext::export(&config).unwrap();
    AvailabilityReplicaSample::export(&config).unwrap();
    MssqlRecoveryEndpoint::export(&config).unwrap();
    MssqlRedoRequest::export(&config).unwrap();
    GeoReplicationSample::export(&config).unwrap();
    MssqlAzureReplicaState::export(&config).unwrap();
    MssqlReplicaDatabaseProgress::export(&config).unwrap();
    MssqlManagedInstanceResourceHistory::export(&config).unwrap();
    MssqlManagedInstanceResourceSample::export(&config).unwrap();
    MssqlReplicationScope::export(&config).unwrap();
    crate::suspect_pages::SuspectPage::export(&config).unwrap();
    crate::suspect_pages::SuspectPageRow::export(&config).unwrap();
    crate::suspect_pages::SuspectPagesScope::export(&config).unwrap();
    crate::suspect_pages::PageDamage::export(&config).unwrap();
}

/// `dev/generated_bindings.py` reads their names from this file, so they stand in no list there.
#[ts_rs::writer]
fn export_rows_of_reads(config: &ts_rs::Config, directory: &std::path::Path) {
    // The table names the request of a host like this. A binding is the same for each of them.
    use crate::activity::MssqlActivityPoint as Request;
    use std::{any::type_name, collections::BTreeSet};
    use ts_rs::{TS, TypeVisitor};

    struct Export<'a> {
        config: &'a ts_rs::Config,
        files: BTreeSet<String>,
    }
    impl TypeVisitor for Export<'_> {
        fn visit<T: TS + 'static + ?Sized>(&mut self) {
            let own = type_name::<T>().starts_with(concat!(env!("CARGO_CRATE_NAME"), "::"));
            let Some(file) = T::output_path().filter(|_| own) else { return };
            if self.files.insert(file.to_str().unwrap().to_owned()) {
                T::export(self.config).unwrap();
                T::visit_dependencies(self);
            }
        }
    }
    let mut export = Export { config, files: BTreeSet::new() };
    macro_rules! visit_rows {
        (
            forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
            every_engine { $($common:ident = $common_form:ident $common_read:ty => $common_fact:ident($common_row:ty);)* }
            selected { $($about:ident = $about_read:ty => $about_fact:ident($about_row:ty), $selection:ident($target:ty), $scope:ident { $seen:ident: $seen_ty:ty };)* }
            own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
            shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
        ) => {
            $(export.visit::<$row>();)*
            $(export.visit::<$common_row>();)*
            $(export.visit::<$about_row>();)*
            $($(export.visit::<$own_row>();)*)*
            $($(export.visit::<$shared_row>();)*)*
        };
    }
    crate::reads::every_read! { visit_rows }
    std::fs::write(directory.join("rows-of-reads.json"), serde_json::to_vec(&export.files).unwrap()).unwrap();
}
