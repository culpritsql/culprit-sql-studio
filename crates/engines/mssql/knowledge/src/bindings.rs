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
use crate::replication::samples::{
    AvailabilityGroupContext, AvailabilityReplicaContext, AvailabilityReplicaSample, GeoReplicationSample,
    MssqlAzureReplicaState, MssqlReplicaDatabaseProgress,
};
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
    AvailabilityGroupContext::export(&config).unwrap();
    AvailabilityReplicaContext::export(&config).unwrap();
    AvailabilityReplicaSample::export(&config).unwrap();
    GeoReplicationSample::export(&config).unwrap();
    MssqlAzureReplicaState::export(&config).unwrap();
    MssqlReplicaDatabaseProgress::export(&config).unwrap();
    MssqlManagedInstanceResourceHistory::export(&config).unwrap();
    MssqlManagedInstanceResourceLayout::export(&config).unwrap();
    MssqlManagedInstanceResourceSample::export(&config).unwrap();
    MssqlReplicationScope::export(&config).unwrap();
}
