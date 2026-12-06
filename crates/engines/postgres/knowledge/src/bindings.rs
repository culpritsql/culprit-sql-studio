//! Export this engine's public declarations without recursively taking ownership of their dependencies.

use ts_rs::{Config, TS};

#[test]
fn export_engine_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_POSTGRES_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::facts::PostgresFact::<(), (), (), (), (), (), ()>::export(&config).unwrap();
    crate::timescale::HypertableStorage::export(&config).unwrap();
    crate::timescale::HypertableChunk::export(&config).unwrap();
    crate::replication_errors::PostgresReplicationError::export(&config).unwrap();
    crate::replication_errors::PostgresSubscriptionConflict::export(&config).unwrap();
    use crate::settings::cohort::*;
    PostgresSettingsRead::<()>::export(&config).unwrap();
    PostgresSettingsContext::export(&config).unwrap();
    PostgresSettingsFormat::export(&config).unwrap();
    PostgresSettingsAcquisition::export(&config).unwrap();
    PostgresSettingsAcquisitionGap::export(&config).unwrap();
    PostgresSettingsAdviceLimit::export(&config).unwrap();
    crate::transaction_metadata::TransactionMetadataWait::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruChange::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruChangeGap::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruCounterChange::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruCounters::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruKind::export(&config).unwrap();
    crate::transaction_metadata::PostgresTransactionMetadata::<()>::export(&config).unwrap();
    crate::transaction_metadata::PostgresSubtransactionCache::<()>::export(&config).unwrap();
    crate::timescale::jobs::evidence::TimescaleJobsSnapshot::<()>::export(&config).unwrap();
    crate::source_question::PostgresQuestion::export(&config).unwrap();
    crate::source_question::PostgresDataset::export(&config).unwrap();
    use crate::secondary_recovery::*;
    PostgresReadableSecondaryRecoveryPoint::<(), (), ()>::export(&config).unwrap();
    PostgresRecoveryEndpoint::<(), ()>::export(&config).unwrap();
    PostgresRecoveryProcess::export(&config).unwrap();
    PostgresRecoveryRelationEdge::export(&config).unwrap();
    PostgresRelationLockMode::export(&config).unwrap();
    crate::relation_locks::PostgresLockBlocker::export(&config).unwrap();
    crate::relation_locks::PostgresLockPoint::export(&config).unwrap();
    PostgresRelationLockTag::export(&config).unwrap();
    crate::maintenance::FreezeAge::export(&config).unwrap();
    crate::maintenance_progress::PostgresAnalyzeProgress::export(&config).unwrap();
    crate::maintenance_progress::PostgresClusterProgress::export(&config).unwrap();
    crate::request_work::PostgresCopyCommand::export(&config).unwrap();
    crate::request_work::PostgresCopyIo::export(&config).unwrap();
    crate::request_work::PostgresCopyProgress::export(&config).unwrap();
    crate::maintenance_progress::PostgresIndexBuildProgress::export(&config).unwrap();
    crate::maintenance_progress::PostgresIndexBuildWait::export(&config).unwrap();
    crate::maintenance_progress::PostgresIndexWaitPhase::export(&config).unwrap();
    crate::native_failures::log::PostgresLogDeadlock::export(&config).unwrap();
    crate::native_failures::log::PostgresLogDeadlockProcess::export(&config).unwrap();
    crate::native_failures::log::PostgresLogDeadlockResource::export(&config).unwrap();
    crate::native_failures::log::PostgresLogFailureObservation::export(&config).unwrap();
    crate::native_failures::log::PostgresLogFailuresSnapshot::export(&config).unwrap();
    crate::maintenance_progress::PostgresMaintenanceProgressObservation::export(&config).unwrap();
    crate::maintenance_progress::PostgresMaintenanceWork::export(&config).unwrap();
    crate::secondary_recovery::PostgresRecoveryConflictKind::export(&config).unwrap();
    crate::maintenance_progress::PostgresVacuumProgress::export(&config).unwrap();
    crate::secondary_recovery::RecoveryConflictChange::export(&config).unwrap();
    crate::secondary_recovery::RecoveryConflictDeltaGap::export(&config).unwrap();
    crate::retention::RetentionCoverage::export(&config).unwrap();
    crate::retention::RetentionHorizon::export(&config).unwrap();
    crate::retention::RetentionObservation::export(&config).unwrap();
    crate::retention::RetentionQueryContext::export(&config).unwrap();
    crate::retention::RetentionQueryRelationship::export(&config).unwrap();
    crate::retention::RetentionSnapshot::export(&config).unwrap();
    crate::retention::RetentionSourceCoverage::export(&config).unwrap();
    crate::retention::RetentionTransactionContext::export(&config).unwrap();
}
