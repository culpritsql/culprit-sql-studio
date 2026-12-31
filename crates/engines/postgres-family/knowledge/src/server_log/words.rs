//! What a failure of the server log means, and what a person reads about it.

use culprit_check_kit::incident_limit::{FailureWeight, LoggedFailure, RepeatedFailure};
use culprit_check_kit::sections::failures::{FailureView, LockFailure, RecordedFailure, entry};
use culprit_model::{
    UtcInstant,
    i18n::{Message, ReportText},
    message,
    native_failures::NativeFailureBatch,
};
use culprit_protocol::diagnostic_revision::Moment;

use super::{FailureKind, LogFailure, OwnDeadlock};

/// Whether this failure is a trouble, and whether one of its kind is enough for an incident.
///
/// The log has every error, also a duplicate key that the application expects. It doesn't say how often the statement
/// ran, so nothing here can tell whether that is many. Such an error is recorded and opens nothing by itself.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn incident_weight<Own>(row: &LogFailure<Own>) -> Option<FailureWeight> {
    use FailureKind::*;
    Some(match FailureKind::from_sql_state(&row.sql_state) {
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

fn once<Own>(row: &LogFailure<Own>, why: &'static str) -> FailureWeight {
    FailureWeight::Once(LoggedFailure { why, error: row.sql_state.clone(), only_at: None })
}

/// When the server wrote the entry. Its place in a read is another one each time.
pub fn moment<Own>(row: &LogFailure<Own>) -> Moment {
    let utc = row.timestamp_utc.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    utc.as_ref().map_or_else(|| Moment::on_the_servers_clock(Some(&row.timestamp)), Moment::at)
}

pub fn recorded_failure<Own: OwnDeadlock>(row: &LogFailure<Own>) -> RecordedFailure<'_> {
    let lock = match row.kind() {
        FailureKind::LockNotAvailable => Some(LockFailure::NotInTime),
        FailureKind::Deadlock => Some(LockFailure::Deadlock),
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

fn limitations<Own: OwnDeadlock>(rows: &[LogFailure<Own>]) -> Vec<ReportText> {
    let mut limitations = Vec::new();
    if !rows.is_empty() {
        limitations
            .push(ReportText::from(message!("view.native_failures.postgres.limit.identity", product = Own::product())));
    }
    if rows.iter().any(|row| row.timestamp_utc.is_none()) {
        limitations.push(ReportText::from(message!("view.native_failures.postgres.limit.clock")));
    }
    if rows.iter().any(|row| row.deadlock.is_some()) {
        limitations.extend(Own::limit().map(ReportText::from));
    }
    limitations
}

/// `deadlock` is what the log says about one, beside its code.
pub fn explanation(sql_state: &str, product: &str, deadlock: Option<Message>) -> (ReportText, ReportText, ReportText) {
    match FailureKind::from_sql_state(sql_state) {
        FailureKind::SequenceLimit => (
            ReportText::from(message!("view.native_failures.postgres.sequence.title")),
            ReportText::from(message!("view.native_failures.postgres.sequence.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.sequence.investigation")),
        ),
        FailureKind::SerializationFailure => (
            ReportText::from(message!("view.native_failures.postgres.serialization.title")),
            ReportText::from(message!("view.native_failures.postgres.serialization.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.serialization.investigation")),
        ),
        FailureKind::DataCorrupted => (
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.title", product = product)),
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.data_corrupted.investigation")),
        ),
        FailureKind::IndexCorrupted => (
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.title", product = product)),
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.index_corrupted.investigation")),
        ),
        FailureKind::AllocationFailure => (
            ReportText::from(message!("view.native_failures.cause.allocation.title")),
            ReportText::from(message!("view.native_failures.cause.allocation.explanation")),
            ReportText::from(message!("view.native_failures.cause.allocation.investigation")),
        ),
        FailureKind::Deadlock => {
            (
                ReportText::from(message!("view.native_failures.postgres.deadlock.title")),
                ReportText::from(deadlock.unwrap_or_else(|| {
                    message!("view.native_failures.postgres.deadlock.explanation", product = product)
                })),
                ReportText::from(message!("view.native_failures.postgres.deadlock.investigation")),
            )
        }
        FailureKind::QueryCanceled => (
            ReportText::from(message!("view.native_failures.postgres.canceled.title")),
            ReportText::from(message!("view.native_failures.postgres.canceled.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.canceled.investigation")),
        ),
        FailureKind::InsufficientResources => (
            ReportText::from(message!("view.native_failures.postgres.resources.title")),
            ReportText::from(message!("view.native_failures.postgres.resources.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.resources.investigation")),
        ),
        FailureKind::DiskFull => (
            ReportText::from(message!("view.native_failures.postgres.disk.title")),
            ReportText::from(message!("view.native_failures.postgres.disk.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.disk.investigation")),
        ),
        FailureKind::TooManyConnections => (
            ReportText::from(message!("view.native_failures.postgres.connections.title")),
            ReportText::from(message!("view.native_failures.postgres.connections.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.connections.investigation")),
        ),
        FailureKind::ConfigurationLimit => (
            ReportText::from(message!("view.native_failures.postgres.configuration.title")),
            ReportText::from(message!("view.native_failures.postgres.configuration.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.configuration.investigation")),
        ),
        FailureKind::ProgramLimit => (
            ReportText::from(message!("view.native_failures.postgres.program.title")),
            ReportText::from(message!("view.native_failures.postgres.program.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.program.investigation")),
        ),
        FailureKind::LockNotAvailable => (
            ReportText::from(message!("view.native_failures.postgres.lock.title")),
            ReportText::from(message!("view.native_failures.postgres.lock.explanation")),
            ReportText::from(message!("view.native_failures.postgres.lock.investigation")),
        ),
        FailureKind::AdminShutdown => (
            ReportText::from(message!("view.native_failures.postgres.admin.title")),
            ReportText::from(message!("view.native_failures.postgres.admin.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.admin.investigation")),
        ),
        FailureKind::CrashShutdown => (
            ReportText::from(message!("view.native_failures.postgres.crash.title")),
            ReportText::from(message!("view.native_failures.postgres.crash.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.crash.investigation")),
        ),
        FailureKind::CannotConnectNow => (
            ReportText::from(message!("view.native_failures.postgres.unavailable.title")),
            ReportText::from(message!("view.native_failures.postgres.unavailable.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.unavailable.investigation")),
        ),
        FailureKind::DatabaseDropped => (
            ReportText::from(message!("view.native_failures.postgres.dropped.title")),
            ReportText::from(message!("view.native_failures.postgres.dropped.explanation", product = product)),
            ReportText::from(message!("view.native_failures.postgres.dropped.investigation")),
        ),
        FailureKind::IdleSessionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.idle_session.title")),
            ReportText::from(message!("view.native_failures.postgres.idle_session.explanation")),
            ReportText::from(message!("view.native_failures.postgres.idle_session.investigation")),
        ),
        FailureKind::IdleTransactionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.title")),
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.explanation")),
            ReportText::from(message!("view.native_failures.postgres.idle_transaction.investigation")),
        ),
        FailureKind::TransactionTimeout => (
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.title")),
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.explanation")),
            ReportText::from(message!("view.native_failures.postgres.transaction_timeout.investigation")),
        ),
        FailureKind::Unclassified => culprit_check_kit::sections::unclassified_failure_texts(Some(sql_state)),
    }
}

pub fn view<Own: OwnDeadlock>(batch: &NativeFailureBatch<LogFailure<Own>>) -> FailureView<'_, LogFailure<Own>> {
    FailureView {
        batch,
        limitations,
        explain: |row| {
            let deadlock = row.deadlock.as_ref().map(Own::explanation);
            entry(row.position, explanation(&row.sql_state, Own::product(), deadlock))
        },
    }
}
