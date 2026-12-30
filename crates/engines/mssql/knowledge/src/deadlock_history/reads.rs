//! Recent deadlocks: from configured system_health event files, or on Azure SQL Database from an explicitly configured
//! database-scoped event session. Server target-data views are never read. The parser also reads saved .xdl files; XML with a DTD
//! is refused, so entities never resolve.

pub mod capture;
pub mod continued;
use continued::Newest;
use culprit_model::coverage::UnreadLog;
use culprit_model::i18n::{LocalizedText, Message, MessageValue};
use culprit_model::plan::deadlock::{Deadlock, DeadlockReport};
use culprit_model::{ErrorCode, MeasurementScope, Result, message, parse_utc_instant, t};
use culprit_mssql_portable::plan::deadlocks::separate;
use culprit_protocol::CollectionBudget;
use native::ReadFailure;
use std::iter::once;

use crate::event_files::{read_back_to, utc};
use crate::row::{integer, invalid_data, text};
use crate::session::{ReadError, SqlServerSession};
pub mod database;
pub use database::ConfiguredSession as ConfiguredDatabaseSession;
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

fn files_unreadable(error: &dyn std::fmt::Display) -> Message {
    let error = MessageValue::private_engine_text(error.to_string());
    message!("provider.mssql.deadlocks.files_unreadable", error = error)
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
    let now = parse_utc_instant(&until).map_err(|_| invalid_data())?;
    let cutoff = now - chrono::Duration::hours(i64::from(hours));
    let is_azure = integer(server, "edition")? == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
    let (scope, recent, newest);
    if is_azure {
        report.source = database_session();
        scope = MeasurementScope::Database;
        recent = message!("provider.mssql.deadlocks.database_session_recent");
        let events = database::read_with_parser(io, &database, &cutoff.to_rfc3339(), &until).await;
        newest = events.map(|events| Newest { events, unread: None });
    } else {
        report.source = system_health_files();
        scope = MeasurementScope::Server;
        recent = message!("provider.mssql.deadlocks.configured_file_recent");
        newest = system_health::newest(io, (cutoff, now), READ_LIMIT).await;
    }
    match newest {
        Ok(newest) => {
            let (deadlocks, left_out) = first_of(newest, &report.source)?;
            report.scope = Some(scope);
            report.deadlocks = deadlocks;
            report.note = Some(Message::sequence(once(recent).chain(left_out).collect(), "\n").into());
            report.recent_only = true;
        }
        Err(ReadFailure { error, parser }) => {
            let failure = match error.code {
                _ if is_azure => database_session_unreadable(&error),
                ErrorCode::Unsupported => message!("provider.mssql.deadlocks.configured_file_unavailable"),
                _ => files_unreadable(&error),
            };
            report.note = Some(with_parser_note(failure, parser));
            report.recent_only = is_azure;
        }
    }
    Ok(report)
}

/// As many of the newest deadlocks as one answer shows, and what it says about the others. One report can have more of them
/// than that.
fn first_of(newest: Newest, source: &str) -> Result<(Vec<Deadlock>, Vec<Message>)> {
    let Newest { events, mut unread } = newest;
    let (mut deadlocks, mut times, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    for event in events {
        let at = parse_utc_instant(&event.at).map_err(|_| invalid_data())?;
        let room = READ_LIMIT - deadlocks.len();
        if room == 0 {
            unread = Some(cut_at(unread, utc(read_back_to(times.into_iter().rev(), at))));
            break;
        }
        times.push(at);
        let mut of_the_report: Vec<_> = event.graphs.into_iter().flat_map(separate).collect();
        if of_the_report.len() > room {
            notes.push(message!(
                "provider.mssql.deadlocks.report_cut",
                time = MessageValue::Timestamp(event.at),
                count = MessageValue::Count(of_the_report.len() as f64),
                n = room as f64,
                shown = MessageValue::Count(room as f64)
            ));
            of_the_report.truncate(room);
        }
        deadlocks.extend(of_the_report);
    }
    notes.extend(unread.map(|unread| unread.message(source)));
    Deadlock::sort_newest_first(&mut deadlocks);
    Ok((deadlocks, notes))
}

/// The same answer without the deadlocks from before this time.
fn cut_at(unread: Option<UnreadLog>, time: String) -> UnreadLog {
    match unread {
        Some(UnreadLog::Newest { after, before, not_by_time }) => {
            UnreadLog::Newest { after, before: before.max(Some(time)), not_by_time }
        }
        Some(UnreadLog::Before { time: known }) => UnreadLog::Before { time: known.max(time) },
        _ => UnreadLog::Before { time },
    }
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
