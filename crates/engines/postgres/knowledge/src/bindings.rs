//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_POSTGRES_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
    export_rows_of_reads(&config, directory.as_ref());
    crate::reads::PostgresDataset::export(&config).unwrap();
    crate::reads::PostgresQuestion::export(&config).unwrap();
    crate::replication::slot::PostgresSlotLoss::export(&config).unwrap();
    crate::diagnostic_incident::PostgresDiagnosticIncident::export(&config).unwrap();
    crate::incident_history::PostgresIncidentFamily::export(&config).unwrap();
    crate::own_conditions::PostgresOriginalCondition::export(&config).unwrap();
    crate::facts::PostgresFact::<(), (), (), (), (), ()>::export(&config).unwrap();
    crate::timescale::HypertableStorage::export(&config).unwrap();
    crate::timescale::HypertableChunk::export(&config).unwrap();
    crate::replication_errors::PostgresErrorInterval::export(&config).unwrap();
    crate::replication_errors::PostgresErrorReading::export(&config).unwrap();
    crate::replication_errors::PostgresReplicationError::export(&config).unwrap();
    use crate::settings::cohort::*;
    PostgresSettingsRead::export(&config).unwrap();
    PostgresSettingsContext::export(&config).unwrap();
    PostgresSettingsFormat::export(&config).unwrap();
    PostgresSettingsAcquisition::export(&config).unwrap();
    PostgresSettingsAcquisitionGap::export(&config).unwrap();
    PostgresSettingsAdviceLimit::export(&config).unwrap();
    crate::subscription_writers::SubscriptionWritersAnswer::export(&config).unwrap();
    crate::transaction_metadata::TransactionMetadataAnswer::export(&config).unwrap();
    crate::source_question::PostgresAnswer::export(&config).unwrap();
    crate::transaction_metadata::continuation::TransactionMetadataContinuation::<()>::export(&config).unwrap();
    crate::source_question::PostgresPrerequisite::<()>::export(&config).unwrap();
    crate::transaction_metadata::report::TransactionMetadataReport::export(&config).unwrap();
    crate::transaction_metadata::TransactionMetadataWait::export(&config).unwrap();
    crate::replication::PostgresReplicationGauge::export(&config).unwrap();
    crate::diagnostic_signal::PostgresDiagnosticSignal::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruChange::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruChangeGap::export(&config).unwrap();
    crate::transaction_metadata::PostgresSlruCounterChange::export(&config).unwrap();
    crate::timescale::jobs::recorded::TimescaleRunIdentity::export(&config).unwrap();
    crate::timescale::jobs::recorded::TimescaleRunDiagnostics::export(&config).unwrap();
    crate::timescale::jobs::recorded::TimescaleHistoryIdentity::export(&config).unwrap();
    crate::timescale::jobs::recorded::TimescaleErrorIdentity::export(&config).unwrap();
    crate::timescale::jobs::recorded::TimescaleExecutionDiagnostics::export(&config).unwrap();
    crate::relation_locks::PostgresLockBlocker::export(&config).unwrap();
    crate::relation_locks::PostgresLockPoint::export(&config).unwrap();
    crate::maintenance::FreezeAge::export(&config).unwrap();
    crate::maintenance_progress::PostgresIndexBuildWait::export(&config).unwrap();
    crate::maintenance_progress::PostgresIndexWaitPhase::export(&config).unwrap();
    crate::native_failures::deadlock::PostgresLogDeadlock::export(&config).unwrap();
    crate::native_failures::deadlock::PostgresLogDeadlockProcess::export(&config).unwrap();
    crate::native_failures::deadlock::PostgresLogDeadlockResource::export(&config).unwrap();
    crate::secondary_recovery::PostgresRecoveryConflictKind::export(&config).unwrap();
    crate::secondary_recovery::RecoveryConflictChange::export(&config).unwrap();
    crate::secondary_recovery::RecoveryConflictDeltaGap::export(&config).unwrap();
    crate::retention::cleanup::PostgresCleanupPin::export(&config).unwrap();
    crate::timescale::jobs::evidence::incidents::TimescaleRefreshJob::export(&config).unwrap();
}

/// `dev/generated_bindings.py` reads their names from this file, so they stand in no list there.
#[ts_rs::writer]
fn export_rows_of_reads(config: &ts_rs::Config, directory: &std::path::Path) {
    use culprit_protocol::{activity::ActivityRequestFocus, declared_reads::test_support::contracts::Export};
    use ts_rs::{TS, TypeVisitor};
    // The table names the types of a host like this. A binding is the same for each of them.
    type Actor = ();
    type Original = ActivityRequestFocus<Actor>;
    type Conflicts = ();
    type Replay = ();

    let mut export = Export::of(env!("CARGO_CRATE_NAME"), config);
    macro_rules! visit_rows {
        (
            lists { $($list:ident = $list_read:ty => $list_fact:ident($list_row:ty);)* }
            pages { $($page:ident = $page_read:ty $(=> $($page_fact:ident($page_row:ty)),+)?;)* }
            questions { $($(#[$doc:meta])* $question:ident = $question_read:ty => $question_fact:ident($question_row:ty);)* }
            own { $($own:ident = $own_read:ty $(=> $($own_fact:ident($own_row:ty)),+)?;)* }
        ) => {
            $(export.visit::<$list_row>();)*
            $($($(export.visit::<$page_row>();)+)?)*
            $(export.visit::<$question_row>();)*
            // A type of another package can hold one of these.
            $($($(export.visit::<$own_row>(); <$own_row as TS>::visit_generics(&mut export);)+)?)*
        };
    }
    crate::reads::every_read! { visit_rows }
    export.finish(directory);
}
