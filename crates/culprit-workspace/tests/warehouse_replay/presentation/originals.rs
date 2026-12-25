//! One admitted example per catalog entry. Adding a route requires choosing its original.
use crate::capture_fixtures as cases;
use culprit_core::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_workspace::{
    evidence::Analysis,
    fixture_admission::{cases::*, recorded::*},
};

pub(super) type Original = (CollectionDescription, Vec<TelemetryRecord>);

pub(super) fn originals(analysis: Analysis) -> (Original, Option<Original>) {
    let primary = match analysis {
        Analysis::IncidentHistory => {
            cases::incident_history::incident_history_evidence(cases::incident_history::IncidentHistoryCase::Ongoing)
        }
        Analysis::Queries => cases::queries::query_evidence(),
        Analysis::SourceOverhead => task_space_evidence_cases().remove(0),
        Analysis::Blocking => blocking_evidence(BlockingCase::Matched),
        Analysis::SessionCensus => session_census_evidence(SessionCensusCase::Idle),
        Analysis::MemoryFailures => memory_failure_evidence(),
        Analysis::NativeFailures => native_failure_evidence_cases().remove(0),
        Analysis::Jobs => jobs_evidence(JobsCase::Failed),
        Analysis::RequestMemory => request_memory_evidence_cases().remove(0),
        Analysis::SessionMemory => session_memory_original(),
        Analysis::PageWaits => page_wait_evidence_cases().remove(0),
        Analysis::PageWaitWriters => {
            cases::page_writers::page_writer_evidence(cases::page_writers::PageWriterCase::TargetWriter)
        }
        Analysis::PageTaskHolders => cases::page_task_holders::page_task_holder_evidence(
            cases::page_task_holders::PageTaskHolderCase::QualifiedBoth,
        ),
        Analysis::StatementWork => statement_work_original(),
        Analysis::CompletedSpills => recorded_spills(),
        Analysis::PageServerReads => {
            let case = page_server_read_evidence_cases().remove(0);
            (case.source, case.records)
        }
        Analysis::QueryWaitFragments => query_wait_fragment_evidence(),
        Analysis::RuntimeFragments => runtime_fragment_with_missing_mean(),
        Analysis::StatementGrants => {
            cases::statement_grants::statement_grant_evidence(cases::statement_grants::StatementGrantCase::Complete)
        }
        Analysis::CacheEntryMemory => cases::cache_entry_memory::cache_entry_memory_evidence(
            cases::cache_entry_memory::CacheEntryMemoryCase::Complete,
        ),
        Analysis::RuntimeDistributions => {
            crate::common::runtime_distributions::runtime_distribution_evidence_cases().remove(0)
        }
        Analysis::CachedPlans => object_definition_evidence_cases().remove(0),
        Analysis::Compilation => query_compilation_evidence(),
        Analysis::CompilerAdmission => cases::investigations::compiler_admission::compiler_admission_evidence(),
        Analysis::Maintenance => activity_original(),
        Analysis::MaintenanceProgress => maintenance_progress_original(),
        Analysis::MaintenanceBlocking => {
            let pair = maintenance_blocking_evidence(MaintenanceBlockingCase::Matched);
            return (
                (pair.maintenance_source, pair.maintenance_rows),
                Some((pair.blocking_source, pair.blocking_rows)),
            );
        }
        Analysis::CurrentRequestWork => current_request_work_evidence_cases().remove(0),
        Analysis::Replication => replication_original(),
        Analysis::ConnectionOutcomes => connection_outcome_original(),
        Analysis::CounterRatios => {
            cases::counter_ratios::counter_ratio_evidence(cases::counter_ratios::CounterRatioCase::Exact)
        }
        Analysis::PerformanceCounters => performance_counter_evidence(PerformanceCounterCase::Exact),
        Analysis::DatabaseProperties => database_properties_evidence(DatabasePropertiesCase::Exact),
        Analysis::TableFullText => table_full_text_evidence(TableFullTextCase::Enabled),
        Analysis::TableTemporal => table_temporal_evidence(TableTemporalCase::Ordinary),
        Analysis::IndexConfiguration => index_configuration_evidence(IndexConfigurationCase::Mixed),
        Analysis::IndexedViews => indexed_views_evidence(IndexedViewsCase::Present),
        Analysis::InstanceResources => instance_resource_evidence(InstanceResourceCase::Exact),
        Analysis::ManagedInstanceResources => managed_instance_resource_case(ManagedInstanceResourceCase::Complete),
        Analysis::Storage => storage_evidence(StorageCase::Exact),
        Analysis::WaitCounters => wait_counter_evidence(WaitCounterCase::Exact),
        Analysis::Cleanup => cases::cleanup::cleanup_evidence(cases::cleanup::CleanupCase::PersistentVersions),
        Analysis::Cdc => cdc_evidence(CdcCase::ErrorAndProgress),
        Analysis::ChangeFeed => change_feed_evidence(ChangeFeedCase::ProgressAndError),
        Analysis::ColumnstoreRowgroups => columnstore_rowgroup_evidence(ColumnstoreRowgroupCase::States),
        Analysis::FullTextPopulations => full_text_population_evidence(FullTextPopulationCase::Processing),
        Analysis::TableMemory => table_memory_evidence(TableMemoryCase::Exact),
        Analysis::GroupReplication => group_replication_evidence(GroupReplicationCase::Queued),
        Analysis::Galera => galera_evidence(GaleraCase::Queued),
        Analysis::BackupHistory => backup_history_evidence(BackupHistoryCase::AzureNative),
        Analysis::Tuning => cases::tuning::tuning_evidence(cases::tuning::TuningCase::Complete),
        Analysis::Report(report) => match report.name {
            "task-space" => task_space_evidence_cases().remove(0),
            other => panic!("choose an original for {other}"),
        },
        Analysis::Section(section) => match section.name {
            "configured-log-rates" => configured_log_rate_original(),
            "hyperscale-log-components" => hyperscale_log_component_evidence_cases().remove(0),
            "memory-clerks" => memory_clerk_evidence(MemoryClerkCase::SharedInstance),
            "pool-settings" => pool_settings_evidence(PoolSettingsCase::Exact),
            "tempdb-metadata-memory" => tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved),
            other => panic!("choose an original for {other}"),
        },
    };
    (primary, None)
}
