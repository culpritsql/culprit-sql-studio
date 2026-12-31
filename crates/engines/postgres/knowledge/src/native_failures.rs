//! Retained native server conditions and their diagnostic wording.

use culprit_check_kit::incident_limit::{FailureWeight, LoggedFailure, RepeatedFailure};
use culprit_check_kit::sections::failures::{FailureView, LockFailure, RecordedFailure, entry};
use culprit_model::{UtcInstant, i18n::ReportText, message};
use culprit_protocol::diagnostic_revision::Moment;
pub mod log;
pub mod structured_logs;

use culprit_model::plan::deadlock::DeadlockPattern;
pub use culprit_postgres_portable::failure_kind::PostgresFailureKind;

/// Whether this failure is a trouble, and whether one of its kind is enough for an incident.
///
/// The log has every error, also a duplicate key that the application expects. It doesn't say how often the statement
/// ran, so nothing here can tell whether that is many. Such an error is recorded and opens nothing by itself.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn incident_weight(row: &log::PostgresLogFailureObservation) -> Option<FailureWeight> {
    use PostgresFailureKind::*;
    Some(match PostgresFailureKind::from_sql_state(&row.sql_state) {
        DataCorrupted | IndexCorrupted => once(row, "the data may be damaged"),
        CrashShutdown => once(row, "the server crashed"),
        AllocationFailure => once(row, "the server ran out of memory"),
        DiskFull => once(row, "the disk has no space left"),
        SequenceLimit => once(row, "no further row can be inserted"),
        Deadlock => FailureWeight::Once(LoggedFailure {
            why: "the server ended the work of one of them",
            error: row.sql_state.clone(),
            only_at: Some(moment(row).mark),
        }),
        TooManyConnections => {
            FailureWeight::Repeated(RepeatedFailure { error: row.sql_state.clone(), statement: None })
        }
        SerializationFailure
        | QueryCanceled
        | InsufficientResources
        | ConfigurationLimit
        | ProgramLimit
        | LockNotAvailable
        | AdminShutdown
        | CannotConnectNow
        | DatabaseDropped
        | IdleSessionTimeout
        | IdleTransactionTimeout
        | TransactionTimeout
        | Unclassified => return None,
    })
}

fn once(row: &log::PostgresLogFailureObservation, why: &'static str) -> FailureWeight {
    FailureWeight::Once(LoggedFailure { why, error: row.sql_state.clone(), only_at: None })
}

/// When the server wrote the entry. Its place in a read is another one each time.
pub fn moment(row: &log::PostgresLogFailureObservation) -> Moment {
    let utc = row.timestamp_utc.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    utc.as_ref().map_or_else(|| Moment::on_the_servers_clock(Some(&row.timestamp)), Moment::at)
}

pub fn recorded_failure(row: &log::PostgresLogFailureObservation) -> RecordedFailure<'_> {
    let lock = match row.kind() {
        PostgresFailureKind::LockNotAvailable => Some(LockFailure::NotInTime),
        PostgresFailureKind::Deadlock => Some(LockFailure::Deadlock),
        _ => None,
    };
    RecordedFailure {
        position: row.position,
        at: row.timestamp_utc.as_deref(),
        database: row.database.as_deref(),
        session: row.process_id.as_deref(),
        lock,
        statement: Some(&row.statement),
        client: Some(&row.client),
        deadlock: row.deadlock_graph(),
    }
}

pub fn limitations(has_rows: bool, missing_qualified_time: bool) -> Vec<ReportText> {
    let mut limitations = Vec::new();
    if has_rows {
        limitations.push(ReportText::from(message!("view.native_failures.postgres.limit.identity")));
    }
    if missing_qualified_time {
        limitations.push(ReportText::from(message!("view.native_failures.postgres.limit.clock")));
    }
    limitations
}

pub fn explanation(sql_state: &str, pattern: Option<DeadlockPattern>) -> (ReportText, ReportText, ReportText) {
    match PostgresFailureKind::from_sql_state(sql_state) {
        PostgresFailureKind::SequenceLimit => (
            ReportText::from(message!("view.native_failures.postgres.sequence.title")),
            ReportText::from(message!("view.native_failures.postgres.sequence.explanation")),
            ReportText::from(message!("view.native_failures.postgres.sequence.investigation")),
        ),
        PostgresFailureKind::SerializationFailure => (
            ReportText::from(message!("view.native_failures.postgres.serialization.title")),
            ReportText::from(message!("view.native_failures.postgres.serialization.explanation")),
            ReportText::from(message!("view.native_failures.postgres.serialization.investigation")),
        ),
        PostgresFailureKind::DataCorrupted => (
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.title")),
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.explanation")),
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.investigation")),
        ),
        PostgresFailureKind::IndexCorrupted => (
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.title")),
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.explanation")),
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.investigation")),
        ),
        PostgresFailureKind::AllocationFailure => (
            ReportText::from(message!("view.native_failures.cause.allocation.title")),
            ReportText::from(message!("view.native_failures.cause.allocation.explanation")),
            ReportText::from(message!("view.native_failures.cause.allocation.investigation")),
        ),
        PostgresFailureKind::Deadlock => (
            ReportText::from(message!("view.native_failures.postgres.deadlock.title")),
            match pattern {
                Some(pattern) => ReportText::from(message!(
                    "view.native_failures.postgres.deadlock.graph",
                    pattern = pattern.label()
                )),
                None => ReportText::from(message!("view.native_failures.postgres.deadlock.explanation")),
            },
            ReportText::from(message!("view.native_failures.postgres.deadlock.investigation")),
        ),
        PostgresFailureKind::QueryCanceled => (
            ReportText::from(message!("view.native_failures.postgres.canceled.title")),
            ReportText::from(message!("view.native_failures.postgres.canceled.explanation")),
            ReportText::from(message!("view.native_failures.postgres.canceled.investigation")),
        ),
        PostgresFailureKind::InsufficientResources => (
            ReportText::from(message!("view.native_failures.postgres.resources.title")),
            ReportText::from(message!("view.native_failures.postgres.resources.explanation")),
            ReportText::from(message!("view.native_failures.postgres.resources.investigation")),
        ),
        PostgresFailureKind::DiskFull => (
            ReportText::from(message!("view.native_failures.postgres.disk.title")),
            ReportText::from(message!("view.native_failures.postgres.disk.explanation")),
            ReportText::from(message!("view.native_failures.postgres.disk.investigation")),
        ),
        PostgresFailureKind::TooManyConnections => (
            ReportText::from(message!("view.native_failures.postgres.connections.title")),
            ReportText::from(message!("view.native_failures.postgres.connections.explanation")),
            ReportText::from(message!("view.native_failures.postgres.connections.investigation")),
        ),
        PostgresFailureKind::ConfigurationLimit => (
            ReportText::from(message!("view.native_failures.postgres.configuration.title")),
            ReportText::from(message!("view.native_failures.postgres.configuration.explanation")),
            ReportText::from(message!("view.native_failures.postgres.configuration.investigation")),
        ),
        PostgresFailureKind::ProgramLimit => (
            ReportText::from(message!("view.native_failures.postgres.program.title")),
            ReportText::from(message!("view.native_failures.postgres.program.explanation")),
            ReportText::from(message!("view.native_failures.postgres.program.investigation")),
        ),
        PostgresFailureKind::LockNotAvailable => (
            ReportText::from(message!("view.native_failures.postgres.lock.title")),
            ReportText::from(message!("view.native_failures.postgres.lock.explanation")),
            ReportText::from(message!("view.native_failures.postgres.lock.investigation")),
        ),
        PostgresFailureKind::AdminShutdown => (
            ReportText::from(message!("view.native_failures.postgres.admin.title")),
            ReportText::from(message!("view.native_failures.postgres.admin.explanation")),
            ReportText::from(message!("view.native_failures.postgres.admin.investigation")),
        ),
        PostgresFailureKind::CrashShutdown => (
            ReportText::from(message!("view.native_failures.postgres.crash.title")),
            ReportText::from(message!("view.native_failures.postgres.crash.explanation")),
            ReportText::from(message!("view.native_failures.postgres.crash.investigation")),
        ),
        PostgresFailureKind::CannotConnectNow => (
            ReportText::from(message!("view.native_failures.postgres.unavailable.title")),
            ReportText::from(message!("view.native_failures.postgres.unavailable.explanation")),
            ReportText::from(message!("view.native_failures.postgres.unavailable.investigation")),
        ),
        PostgresFailureKind::DatabaseDropped => (
            ReportText::from(message!("view.native_failures.postgres.dropped.title")),
            ReportText::from(message!("view.native_failures.postgres.dropped.explanation")),
            ReportText::from(message!("view.native_failures.postgres.dropped.investigation")),
        ),
        PostgresFailureKind::IdleSessionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.idle_session.title")),
            ReportText::from(message!("view.native_failures.postgres.idle_session.explanation")),
            ReportText::from(message!("view.native_failures.postgres.idle_session.investigation")),
        ),
        PostgresFailureKind::IdleTransactionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.title")),
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.explanation")),
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.investigation")),
        ),
        PostgresFailureKind::TransactionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.title")),
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.explanation")),
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.investigation")),
        ),
        PostgresFailureKind::Unclassified => culprit_check_kit::sections::unclassified_failure_texts(Some(sql_state)),
    }
}

pub(crate) fn view(batch: &log::PostgresLogFailuresSnapshot) -> FailureView<'_, log::PostgresLogFailureObservation> {
    FailureView {
        batch,
        limitations: |rows| limitations(!rows.is_empty(), rows.iter().any(|row| row.timestamp_utc.is_none())),
        explain: |row| {
            entry(row.position, explanation(&row.sql_state, row.deadlock.as_ref().map(|graph| graph.pattern)))
        },
    }
}
