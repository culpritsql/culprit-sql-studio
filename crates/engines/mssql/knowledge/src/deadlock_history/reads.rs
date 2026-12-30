//! Recent deadlocks: from configured system_health event files, or on Azure SQL Database from an explicitly configured
//! database-scoped event session. Server target-data views are never read. The parser also reads saved .xdl files; XML with a DTD
//! is refused, so entities never resolve.

pub mod capture;
pub mod continued;
use culprit_model::i18n::{LocalizedText, Message, MessageValue};
use culprit_model::plan::deadlock::{Deadlock, DeadlockReport};
use culprit_model::{MeasurementScope, Result, message, t};
use culprit_mssql_portable::plan::deadlocks::separate;
use culprit_protocol::CollectionBudget;

use crate::row::{integer, invalid_data, text};
use crate::session::{ReadError, SqlServerSession};
pub mod database;
pub use database::ConfiguredSession as ConfiguredDatabaseSession;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod native;
pub mod system_health;

/// What both reads of deadlocks may spend.
fn event_budget(requested: &CollectionBudget, queries: u32, events: u32) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(50),
        max_snapshot_rows: requested.max_snapshot_rows.min(events),
        max_pages: requested.max_pages.min(events),
        total_bytes: requested.total_bytes.min(16 * 1024 * 1024),
        max_queries: requested.max_queries.min(queries),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

const READ_LIMIT: usize = 50;

/// The explicitly configured, database-scoped source, as a person reads it.
pub fn database_session() -> String {
    t!("provider.mssql.deadlocks.database_session")
}

pub fn database_session_unreadable(error: &dyn std::fmt::Display) -> Message {
    let error = MessageValue::private_engine_text(error.to_string());
    message!("provider.mssql.deadlocks.database_session_unreadable", error = error)
}

/// The supported server-scoped configured-file source, named independently of its availability.
pub fn system_health_files() -> String {
    t!("provider.mssql.deadlocks.origin")
}

/// Retained deadlocks in the last `since_hours`. SQL Server needs one system_health file, configured by its name
/// or by its full path; Azure SQL Database uses its explicit database event session. Unavailable configuration remains
/// a note and unknown scope, without a runtime-target or server ring fallback. Neither source proves a complete
/// retention horizon.
pub async fn recent<R: SqlServerSession>(io: &mut R, since_hours: f64) -> Result<DeadlockReport> {
    const MIN_RECENT_HOURS: f64 = 1.0;
    const MAX_RECENT_HOURS: f64 = 24.0 * 30.0;
    let label = format!("{since_hours}h");
    if !since_hours.is_finite() || since_hours < 0.0 {
        return Err(culprit_model::Error::invalid(t!("model.window_input.invalid", text = &label)));
    }
    if since_hours < MIN_RECENT_HOURS {
        return Err(culprit_model::Error::invalid(t!("model.window_input.empty", text = &label)));
    }
    if since_hours > MAX_RECENT_HOURS {
        return Err(culprit_model::Error::invalid(t!("model.window_input.too_long", text = &label)));
    }
    let hours = since_hours.round() as u32;
    let mut report = DeadlockReport { since_hours: hours as f64, ..Default::default() };
    let server = io.query(native::SERVER, vec![], 1).await.map_err(ReadError::into_error)?;
    let server = server.first().ok_or_else(invalid_data)?;
    let database = text(server, "db")?;
    let until = culprit_model::time::canonical_time(&text(server, "observed_at")?)?;
    let now = culprit_model::parse_utc_instant(&until).map_err(|_| invalid_data())?;
    let cutoff = now - chrono::Duration::hours(i64::from(hours));
    let from = cutoff.to_rfc3339();
    if integer(server, "edition")? == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        report.source = database_session();
        match native::read_with_parser(io, native::Origin::DatabaseSession, &database, &from, &until, READ_LIMIT, true)
            .await
        {
            Ok(events) => {
                report.scope = Some(MeasurementScope::Database);
                report.deadlocks.extend(events.into_iter().flat_map(|event| event.graphs).flat_map(separate));
                report.note = Some(message!("provider.mssql.deadlocks.database_session_recent").into());
            }
            Err(error) => {
                report.note = Some(with_parser_note(database_session_unreadable(&error.error), error.parser));
            }
        }
        Deadlock::sort_newest_first(&mut report.deadlocks);
        report.recent_only = true;
        return Ok(report);
    }
    report.source = system_health_files();
    match native::read_with_parser(io, native::Origin::SystemHealth, &database, &from, &until, READ_LIMIT, true).await {
        Ok(events) => {
            report.scope = Some(MeasurementScope::Server);
            report.deadlocks.extend(events.into_iter().flat_map(|event| event.graphs).flat_map(separate));
            Deadlock::sort_newest_first(&mut report.deadlocks);
            report.deadlocks.truncate(READ_LIMIT);
            report.note = Some(message!("provider.mssql.deadlocks.configured_file_recent").into());
            report.recent_only = true;
        }
        Err(error) => {
            report.note =
                Some(with_parser_note(message!("provider.mssql.deadlocks.configured_file_unavailable"), error.parser));
        }
    }
    Ok(report)
}

fn with_parser_note(recovery: Message, failure: Option<culprit_mssql_portable::plan::XmlFailure>) -> LocalizedText {
    match failure {
        Some(failure) => Message::sequence(vec![recovery, failure.to_string().into()], "\n").into(),
        None => recovery.into(),
    }
}

#[cfg(test)]
#[path = "../../../portable/src/plan/test_support/one_report.rs"]
pub(crate) mod one_report;
#[cfg(test)]
mod tests;
