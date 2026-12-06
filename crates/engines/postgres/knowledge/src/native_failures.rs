//! Retained native server conditions and their diagnostic wording.

pub mod log;
pub mod structured_logs;

use culprit_model::{plan::deadlock::DeadlockPattern, t};
pub use culprit_postgres_portable::failure_kind::PostgresFailureKind;

pub fn limitations(has_rows: bool, missing_qualified_time: bool) -> Vec<String> {
    let mut limitations = Vec::new();
    if has_rows {
        limitations.push(t!("view.native_failures.postgres.limit.identity"));
    }
    if missing_qualified_time {
        limitations.push(t!("view.native_failures.postgres.limit.clock"));
    }
    limitations
}

pub fn explanation(kind: PostgresFailureKind, pattern: Option<DeadlockPattern>) -> (String, String, String) {
    match kind {
        PostgresFailureKind::SequenceLimit => (
            t!("view.native_failures.postgres.sequence.title"),
            t!("view.native_failures.postgres.sequence.explanation"),
            t!("view.native_failures.postgres.sequence.investigation"),
        ),
        PostgresFailureKind::SerializationFailure => (
            t!("view.native_failures.postgres.serialization.title"),
            t!("view.native_failures.postgres.serialization.explanation"),
            t!("view.native_failures.postgres.serialization.investigation"),
        ),
        PostgresFailureKind::DataCorrupted => (
            t!("view.native_failures.postgres.data_corrupted.title"),
            t!("view.native_failures.postgres.data_corrupted.explanation"),
            t!("view.native_failures.postgres.data_corrupted.investigation"),
        ),
        PostgresFailureKind::IndexCorrupted => (
            t!("view.native_failures.postgres.index_corrupted.title"),
            t!("view.native_failures.postgres.index_corrupted.explanation"),
            t!("view.native_failures.postgres.index_corrupted.investigation"),
        ),
        PostgresFailureKind::AllocationFailure => (
            t!("view.native_failures.cause.allocation.title"),
            t!("view.native_failures.cause.allocation.explanation"),
            t!("view.native_failures.cause.allocation.investigation"),
        ),
        PostgresFailureKind::Deadlock => (
            t!("view.native_failures.postgres.deadlock.title"),
            match pattern {
                Some(pattern) => t!("view.native_failures.postgres.deadlock.graph", pattern = pattern.label()),
                None => t!("view.native_failures.postgres.deadlock.explanation"),
            },
            t!("view.native_failures.postgres.deadlock.investigation"),
        ),
        PostgresFailureKind::QueryCanceled => (
            t!("view.native_failures.postgres.canceled.title"),
            t!("view.native_failures.postgres.canceled.explanation"),
            t!("view.native_failures.postgres.canceled.investigation"),
        ),
        PostgresFailureKind::InsufficientResources => (
            t!("view.native_failures.postgres.resources.title"),
            t!("view.native_failures.postgres.resources.explanation"),
            t!("view.native_failures.postgres.resources.investigation"),
        ),
        PostgresFailureKind::DiskFull => (
            t!("view.native_failures.postgres.disk.title"),
            t!("view.native_failures.postgres.disk.explanation"),
            t!("view.native_failures.postgres.disk.investigation"),
        ),
        PostgresFailureKind::TooManyConnections => (
            t!("view.native_failures.postgres.connections.title"),
            t!("view.native_failures.postgres.connections.explanation"),
            t!("view.native_failures.postgres.connections.investigation"),
        ),
        PostgresFailureKind::ConfigurationLimit => (
            t!("view.native_failures.postgres.configuration.title"),
            t!("view.native_failures.postgres.configuration.explanation"),
            t!("view.native_failures.postgres.configuration.investigation"),
        ),
        PostgresFailureKind::ProgramLimit => (
            t!("view.native_failures.postgres.program.title"),
            t!("view.native_failures.postgres.program.explanation"),
            t!("view.native_failures.postgres.program.investigation"),
        ),
        PostgresFailureKind::LockNotAvailable => (
            t!("view.native_failures.postgres.lock.title"),
            t!("view.native_failures.postgres.lock.explanation"),
            t!("view.native_failures.postgres.lock.investigation"),
        ),
        PostgresFailureKind::AdminShutdown => (
            t!("view.native_failures.postgres.admin.title"),
            t!("view.native_failures.postgres.admin.explanation"),
            t!("view.native_failures.postgres.admin.investigation"),
        ),
        PostgresFailureKind::CrashShutdown => (
            t!("view.native_failures.postgres.crash.title"),
            t!("view.native_failures.postgres.crash.explanation"),
            t!("view.native_failures.postgres.crash.investigation"),
        ),
        PostgresFailureKind::CannotConnectNow => (
            t!("view.native_failures.postgres.unavailable.title"),
            t!("view.native_failures.postgres.unavailable.explanation"),
            t!("view.native_failures.postgres.unavailable.investigation"),
        ),
        PostgresFailureKind::DatabaseDropped => (
            t!("view.native_failures.postgres.dropped.title"),
            t!("view.native_failures.postgres.dropped.explanation"),
            t!("view.native_failures.postgres.dropped.investigation"),
        ),
        PostgresFailureKind::IdleSessionTimeout => (
            t!("view.native_failures.postgres.idle_session.title"),
            t!("view.native_failures.postgres.idle_session.explanation"),
            t!("view.native_failures.postgres.idle_session.investigation"),
        ),
        PostgresFailureKind::IdleTransactionTimeout => (
            t!("view.native_failures.postgres.idle_transaction.title"),
            t!("view.native_failures.postgres.idle_transaction.explanation"),
            t!("view.native_failures.postgres.idle_transaction.investigation"),
        ),
        PostgresFailureKind::TransactionTimeout => (
            t!("view.native_failures.postgres.transaction_timeout.title"),
            t!("view.native_failures.postgres.transaction_timeout.explanation"),
            t!("view.native_failures.postgres.transaction_timeout.investigation"),
        ),
        PostgresFailureKind::Unclassified => culprit_check_kit::sections::unclassified_failure_texts(),
    }
}

/// This owner recognizes its native file and retained failure populations under the same engine ID.
pub fn owns_failure_history(engine: &culprit_model::EngineId) -> bool {
    engine == &crate::ID
}
