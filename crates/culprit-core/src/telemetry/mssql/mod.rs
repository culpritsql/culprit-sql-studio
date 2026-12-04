//! SQL Server telemetry observations, catalog definitions, and operational snapshots.
use super::*;

mod azure_replica_state;
mod backup_history;
mod cache_entry_memory;
mod cached_definitions;
mod cached_runtime_read;
mod cdc;
mod change_capture;
mod change_feed;
mod check_constraints;
mod cleanup;
mod columns;
mod columnstore_rowgroups;
mod compilation;
pub(in crate::telemetry) mod compiler_admission;
mod configured_log_rates;
mod counter_samples;
mod current_execution_profile;
mod database_properties;
mod foreign_keys;
mod full_text_populations;
mod hyperscale_log_components;
mod hyperscale_replicas;
mod index_operations;
mod indexes;
mod instance_resources;
mod memory_failures;
mod missing_indexes;
mod objects;
mod page_waits;
mod partitions;
mod persistent_versions;
mod pool_current;
mod queues;
mod relational_input_proof;
mod replica_database_progress;
pub(in crate::telemetry) mod request_resources;
mod sources;
mod statistics;
mod storage;
mod suspect_pages;
mod table_memory;
mod tables;
mod tempdb_metadata_memory;
mod transactions;
mod triggers;
pub(crate) mod tuning;
pub(in crate::telemetry) mod worker_starvation;

pub use azure_replica_state::*;
pub use backup_history::*;
pub use cache_entry_memory::*;
pub use cached_definitions::*;
pub use cached_runtime_read::{
    CACHED_RUNTIME_READ_SOURCE, CachedRuntimeRead, CachedRuntimeReadOrigin, cached_statement_read_id,
    cached_statement_read_key,
};
pub use cdc::*;
pub use change_capture::{
    MssqlChangeCaptureFamily, MssqlChangeCapturePoint, RecordedChangeCaptureHistories,
    change_capture_owner_is_qualified,
};
pub use change_feed::*;
pub use check_constraints::*;
pub use cleanup::*;
pub use columns::*;
pub use columnstore_rowgroups::*;
pub use compilation::*;
pub use compiler_admission::CompilerAdmissionReferences;
pub use compiler_admission::*;
pub use configured_log_rates::*;
pub use current_execution_profile::*;
pub use database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead, DatabasePropertyCode,
    DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    MssqlDatabaseReplicaRoleUnavailable,
};
pub use foreign_keys::*;
pub use full_text_populations::*;
pub use hyperscale_log_components::*;
pub use hyperscale_replicas::*;
pub use index_operations::*;
pub use indexes::*;
pub use instance_resources::*;
pub use memory_failures::*;
pub use missing_indexes::*;
pub use objects::*;
pub use page_waits::*;
pub use partitions::*;
pub use persistent_versions::*;
pub use pool_current::*;
pub use queues::*;
pub use relational_input_proof::*;
pub use replica_database_progress::*;
pub use request_resources::*;
pub use sources::*;
pub use statistics::*;
pub use storage::{MssqlDatabaseFile, MssqlDatabaseFileProfile};
pub(in crate::telemetry) use storage::{database_file_observation, is_shared_tempdb_log_owner};
pub use suspect_pages::{
    MssqlSuspectPageHistory, SuspectPageHistoryRead, suspect_page_context, suspect_pages_header_is_valid,
};
pub use table_memory::*;
pub use tables::*;
pub use tempdb_metadata_memory::*;
pub use transactions::*;
pub use triggers::*;
pub use tuning::*;
pub use worker_starvation::*;

pub(in crate::telemetry) fn settings_acquisition_uses_execution_partition(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MSSQL
}

pub(in crate::telemetry) fn supports_database_local_catalog_owner(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MSSQL
}

pub(in crate::telemetry) fn supports_process_cpu_subject(subject: &CollectionSubject) -> bool {
    matches!(
        subject,
        CollectionSubject::Shared { resource }
            if resource.engine == crate::engine_ids::MSSQL && resource.kind == SharedResourceKind::Instance
    )
}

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

pub(in crate::telemetry) fn forbids_pool_wait_counters(target: &CollectionTarget) -> bool {
    matches!(
        target,
        CollectionTarget::Shared(pool)
            if pool.engine == crate::engine_ids::MSSQL && pool.kind == SharedResourceKind::Pool
    )
}

pub(in crate::telemetry) fn supports_unidentified_member_database_events(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> bool {
    source == MSSQL_DATABASE_EVENTS_SOURCE
        && matches!(
            (target, partition),
            (
                CollectionTarget::Database(database),
                SourcePartition::InstanceLocal { member: None, epoch: Some(_) }
            ) if database.engine == crate::engine_ids::MSSQL && database.incarnation.is_some()
        )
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
            && MssqlProcessCpuPoint::from_original(sample, &NativeReadContext::from_snapshot(source)?).is_ok());
    }
    Ok(true)
}

pub(in crate::telemetry) fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: Box<NativeReadContext>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    crate::facts::MssqlFact::page_wait_tasks_selection(activity, original_context, original_requests)
}

impl PageWaitWriterFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::MssqlFact::page_wait_writers_selection(Box::new(self.clone()))
    }
}

impl PageTaskHolderFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::MssqlFact::page_task_holders_selection(Box::new(self.clone()))
    }
}

mod grants;
pub use grants::*;

mod wait_counter_snapshot;
pub use wait_counter_snapshot::{MAX_WAIT_COUNTER_OBSERVATIONS, WaitCounterSnapshot};
