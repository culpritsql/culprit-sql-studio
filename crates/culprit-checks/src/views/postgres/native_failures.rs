//! PostgreSQL structured log retained failure interpretation.
use crate::views::native_failures::{NativeFailureDescriptor, explanation_entry, unclassified_texts};
use culprit_core::{
    DeadlockPattern,
    facts::{EngineFact, PostgresFact},
    telemetry::{PostgresFailureKind, PostgresLogFailureObservation},
};
use culprit_model::t;

pub(crate) fn descriptor(fact: &EngineFact) -> Option<NativeFailureDescriptor<'_>> {
    let EngineFact::Postgres(PostgresFact::LogFailures(evidence)) = fact else {
        return None;
    };
    let mut engine_limitations = Vec::new();
    if !evidence.observations.is_empty() {
        engine_limitations.push(t!("view.native_failures.postgres.limit.identity"));
    }
    if evidence.observations.iter().any(|row| row.timestamp_utc.is_none()) {
        engine_limitations.push(t!("view.native_failures.postgres.limit.clock"));
    }
    let entries = evidence.observations.iter().map(render_row).collect();
    Some(NativeFailureDescriptor {
        source: &evidence.source,
        has_resource: evidence.resource.is_some(),
        is_valid: evidence.is_valid(),
        engine_limitations,
        entries,
    })
}

fn render_row(row: &PostgresLogFailureObservation) -> culprit_core::RetainedFailureExplanation {
    let (title, explanation, investigation) =
        postgres_explanation(row.kind(), row.deadlock.as_ref().map(|graph| graph.pattern));
    explanation_entry(row.position, title, explanation, investigation)
}

pub(crate) fn postgres_explanation(
    kind: PostgresFailureKind,
    pattern: Option<DeadlockPattern>,
) -> (String, String, String) {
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
        PostgresFailureKind::Unclassified => unclassified_texts(),
    }
}
