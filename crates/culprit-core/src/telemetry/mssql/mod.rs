//! SQL Server telemetry observations, catalog definitions, and operational snapshots.
use super::{
    ActivityRequestSelector, CollectionDescription, CollectionSelection, CollectionSubject, DiagnosticCaptureRef,
    MSSQL_POOL_SETTINGS_SOURCE, MSSQL_PROCESS_CPU_KIND, MssqlNumaNodePoint, MssqlProcessCpuPoint, NativeCounterSet,
    NativeReadContext, Observation, PageTaskHolderFocus, PageWaitWriterFocus, Result, SharedResourceKind,
    SnapshotDataset, cpu_history_candidate, cpu_pool_candidate, database_performance_candidate,
    database_performance_sample_fits_source, numa_node_candidate, numa_node_header_is_valid,
    resource_governor_candidate, resource_governor_fits_source,
};

#[cfg(test)]
mod azure_replica_state;
mod backup_history;
mod cache_entry_memory;
mod cached_definitions;
mod cached_runtime_read;
mod cdc;
mod change_capture;
mod change_feed;
mod cleanup;
mod columnstore_rowgroups;
mod compilation;
pub(in crate::telemetry) mod compiler_admission;
mod configured_log_rates;
mod counter_samples;
pub(crate) use counter_samples::{counter_set_has_valid_payload, counter_set_matches_source};
mod current_execution_profile;
mod database_properties;
mod full_text_populations;
mod hyperscale_log_components;
mod hyperscale_replicas;
#[cfg(test)]
mod indexes;
mod instance_resources;
mod memory_failures;
mod page_waits;
mod pool_current;
mod relational_input_proof;
pub(in crate::telemetry) mod request_resources;
mod sources;
mod storage;
mod suspect_pages;
mod table_memory;
mod tempdb_metadata_memory;
pub(crate) mod tuning;
pub(in crate::telemetry) mod worker_starvation;

pub use backup_history::*;
pub use cache_entry_memory::*;
pub use cached_definitions::*;
pub use cached_runtime_read::{
    CACHED_RUNTIME_READ_SOURCE, CachedRuntimeRead, CachedRuntimeReadOrigin, cached_statement_read_id,
    cached_statement_read_key,
};
pub use cdc::*;
pub use change_capture::{
    MssqlChangeCaptureFamily, MssqlChangeCapturePoint, RecordedChangeCaptureHistories, valid_change_capture_header,
};
pub use change_feed::*;
pub use cleanup::*;
pub use columnstore_rowgroups::*;
pub use compilation::*;
pub use compiler_admission::CompilerAdmissionReferences;
pub use compiler_admission::*;
pub use configured_log_rates::*;
pub use culprit_mssql::catalog::check_constraints::MssqlCheckConstraint;
pub use culprit_mssql::catalog::columns::MssqlColumnDefinition;
pub use culprit_mssql::catalog::foreign_keys::{MssqlForeignKey, MssqlForeignKeyAction, MssqlForeignKeyColumn};
pub use culprit_mssql::catalog::index_operations::{MssqlIndexCounter, MssqlIndexIdentity, MssqlIndexOperations};
pub use culprit_mssql::catalog::indexes::{
    MAX_CURRENT_MSSQL_INDEX_ROWS, MAX_MSSQL_CONFIGURATION_PARTITIONS, MAX_MSSQL_INDEX_COLUMNS, MssqlColumnstoreColumn,
    MssqlColumnstoreConfiguration, MssqlIndexConfiguration, MssqlIndexParentKind, MssqlIndexSnapshot, MssqlIndexUsage,
    MssqlIndexUsageCounters, MssqlIndexedViewCatalog, MssqlPartitionCompression, MssqlStoredIndexOptions,
    mssql_index_rows_are_consistent,
};
pub use culprit_mssql::catalog::missing_indexes::MssqlMissingIndexSnapshot;
pub use culprit_mssql::catalog::objects::MssqlCatalogObject;
pub use culprit_mssql::catalog::partitions::MssqlPartitionBoundary;
pub use culprit_mssql::catalog::statistics::MssqlStatisticsSnapshot;
pub use culprit_mssql::catalog::tables::{
    MssqlFullTextChangeTracking, MssqlFullTextIndex, MssqlTableFullText, MssqlTableSizeSource, MssqlTableSnapshot,
    MssqlTableStorageConfiguration, MssqlTableTemporalConfiguration,
};
pub use culprit_mssql::catalog::triggers::MssqlDmlTrigger;
pub use culprit_mssql::operations::persistent_versions::{MssqlPersistentVersionStore, MssqlVersionCleanupSweep};
pub use culprit_mssql::operations::queues::{QueueKind, QueueSample};
pub use culprit_mssql::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
pub use culprit_mssql::replication::samples::{
    MSSQL_AZURE_REPLICA_STATE_SOURCE, MssqlAzureReplicaState, MssqlReplicaDatabaseProgress,
};
pub use current_execution_profile::*;
pub use database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead, DatabasePropertyCode,
    DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    MssqlDatabaseReplicaRoleUnavailable,
};
pub(crate) use database_properties::{database_properties_point_fits_source, database_properties_read};
pub use full_text_populations::*;
pub use hyperscale_log_components::*;
pub use hyperscale_replicas::*;
pub use instance_resources::*;
pub use memory_failures::*;
pub use page_waits::*;
pub use pool_current::*;
pub use relational_input_proof::*;
pub use request_resources::*;
pub use sources::*;
pub(crate) use storage::database_file_fits_source;
pub use storage::{MssqlDatabaseFile, MssqlDatabaseFileProfile, StorageFileSizeBasis};
pub(crate) use suspect_pages::retained_suspect_pages_from_captured;
pub use suspect_pages::{
    SUSPECT_PAGES_CAPTURE, retained_suspect_pages, suspect_page_context, suspect_page_observation, suspect_page_sample,
    suspect_pages_header_is_valid,
};
pub use table_memory::*;
pub use tempdb_metadata_memory::*;
pub use tuning::*;
pub use worker_starvation::*;

pub(in crate::telemetry) fn is_valid_source_snapshot_selection(
    subject: &CollectionSubject,
    dataset: SnapshotDataset,
    source: &str,
) -> bool {
    dataset == SnapshotDataset::Settings
        && source == MSSQL_POOL_SETTINGS_SOURCE
        && (matches!(subject, CollectionSubject::Database)
            || matches!(
                subject,
                CollectionSubject::Shared { resource }
                    if resource.engine == crate::engine_ids::MSSQL && resource.kind == SharedResourceKind::Pool
            ))
}

pub(in crate::telemetry) fn counter_set_fits_source(
    sample: &NativeCounterSet,
    row: &crate::Observation,
    source: &CollectionDescription,
) -> Result<bool> {
    if cpu_pool_candidate(sample) || cpu_history_candidate(sample) {
        return Ok(false);
    }
    if numa_node_candidate(sample) {
        return Ok(numa_node_header_is_valid(source)
            && MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| row.source == point.kind().source()));
    }
    if database_performance_candidate(sample) {
        return Ok(database_performance_sample_fits_source(sample, source));
    }
    if resource_governor_candidate(sample) {
        return Ok(
            row.source == crate::source_id::PERFORMANCE_COUNTERS && resource_governor_fits_source(sample, source)
        );
    }
    if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
        return Ok(row.source == crate::source_id::PROCESSOR_TOPOLOGY
            && MssqlProcessCpuPoint::from_original(sample, &source.snapshot_read_context()?).is_ok());
    }
    Ok(true)
}

pub(in crate::telemetry) fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: Box<NativeReadContext>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    crate::facts::mssql::page_wait_tasks_selection(activity, original_context, original_requests)
}

impl PageWaitWriterFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_wait_writers_selection(Box::new(self.clone()))
    }
}

impl PageTaskHolderFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_task_holders_selection(Box::new(self.clone()))
    }
}

mod grants;
pub use grants::*;

mod wait_counter_snapshot;
pub use wait_counter_snapshot::{MAX_WAIT_COUNTER_OBSERVATIONS, WaitCounterSnapshot};
