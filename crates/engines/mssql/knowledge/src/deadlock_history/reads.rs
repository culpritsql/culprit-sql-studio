//! What blocked sessions wait for, and recent deadlocks: from configured system_health event files, or on Azure SQL
//! Database from an explicitly configured database-scoped event session. Server target-data views are never read. The parser also
//! reads saved .xdl files; XML with a DTD is refused, so entities never resolve.

pub mod capture;
use culprit_model::i18n::{LocalizedText, Message, MessageValue};
use culprit_model::plan::deadlock::{Deadlock, DeadlockReport};
use culprit_model::{MeasurementScope, Result, message, t};
use culprit_protocol::activity::LockWait;
use std::convert::Infallible;

use crate::row::{integer, invalid_data, text};
use crate::session::rows as query;
use crate::session::{ReadError, SqlServerSession};
pub mod database;
pub use database::ConfiguredSession as ConfiguredDatabaseSession;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod native;
pub mod system_health;

/// The lock each waiting task asked for. Objects in other databases are named only for whole-object locks; row and
/// page locks resolve through this database's partitions.
pub const LOCK_WAITS_SQL: &str = r#"
SELECT
  CAST(wt.session_id AS varchar(10)) AS session_id,
  l.request_mode AS mode,
  l.resource_type AS resource,
  CASE
    WHEN l.resource_type = 'OBJECT'
      THEN OBJECT_SCHEMA_NAME(l.resource_associated_entity_id, l.resource_database_id) + '.'
         + OBJECT_NAME(l.resource_associated_entity_id, l.resource_database_id)
    WHEN p.object_id IS NOT NULL THEN OBJECT_SCHEMA_NAME(p.object_id) + '.' + OBJECT_NAME(p.object_id)
  END AS object_name,
  i.name AS index_name
FROM sys.dm_os_waiting_tasks wt
JOIN sys.dm_tran_locks l ON l.lock_owner_address = wt.resource_address
LEFT JOIN sys.partitions p
  ON l.resource_type IN ('KEY', 'PAGE', 'RID', 'HOBT') AND l.resource_database_id = DB_ID()
 AND p.hobt_id = l.resource_associated_entity_id
LEFT JOIN sys.indexes i ON i.object_id = p.object_id AND i.index_id = p.index_id
WHERE wt.session_id IS NOT NULL AND wt.session_id <> @@SPID
"#;

pub async fn lock_waits(client: &mut impl SqlServerSession) -> Result<Vec<LockWait<Infallible>>> {
    let rows = query(client, LOCK_WAITS_SQL).await?;
    let mut out: Vec<LockWait<Infallible>> = Vec::new();
    for r in rows {
        let session = r.string("session_id");
        // A parallel request has one waiting task per thread; one lock per session is enough to explain it.
        if out.iter().any(|l| l.session == session) {
            continue;
        }
        out.push(LockWait {
            session,
            mode: r.str("mode"),
            resource: r.str("resource"),
            object: r.str("object_name"),
            index: r.str("index_name"),
            native: None,
        });
    }
    Ok(out)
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

/// Retained deadlocks in the last `since_hours`. SQL Server needs an absolute configured system_health file path;
/// Azure SQL Database uses its explicit database event session. Unavailable configuration remains a note and unknown
/// scope, without a runtime-target or server ring fallback. Neither source proves a complete retention horizon.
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
                report.deadlocks.extend(events.into_iter().flat_map(|event| event.graphs));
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
            report.deadlocks.extend(events.into_iter().flat_map(|event| event.graphs));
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
mod tests;
