//! What blocked sessions wait for, and recent deadlocks: from configured system_health event files, or on Azure SQL
//! Database from an explicitly configured database-scoped event session. Server target-data views are never read. The parser also
//! reads saved .xdl files; XML with a DTD is refused, so entities never resolve.

pub mod capture;
pub mod continued;
use culprit_model::i18n::{LocalizedText, Message, MessageValue};
use culprit_model::plan::deadlock::{Deadlock, DeadlockReport};
use culprit_model::{MeasurementScope, Result, message, t};
use culprit_protocol::{
    CollectionBudget,
    activity::{ListedLocks, LockWait},
    read_metrics::ReadCost,
};
use std::convert::Infallible;

use crate::activity::locks::list::{LockList, MAX_LISTED_LOCKS, if_short_enough};
use crate::changing_modules;
use crate::row::{integer, invalid_data, optional_integer, text};
use crate::session::rows as query;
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

/// The locks that somebody still waits for.
const LISTED_WAITS: &str = "  INSERT @waits SELECT request_session_id,request_mode,resource_type,resource_database_id,
   resource_associated_entity_id FROM sys.dm_tran_locks WHERE request_status<>N'GRANT' AND request_session_id<>@@SPID
   OPTION(MAXDOP 1);";

/// The lock each waiting task asked for. Objects in other databases are named only for whole-object locks; row and
/// page locks resolve through this database's partitions.
///
/// OBJECT_NAME waits while somebody changes the object, and one of them would then cost every lock of the list. So the
/// names of this database come from sys.objects, and those of others only from objects that nobody is changing.
///
/// The list is read only if somebody waits. A parallel request reports that it waits for its own tasks, and one of those can
/// wait for a lock.
fn lock_waits_sql() -> String {
    let named = changing_modules::named("w.database_id", "w.entity");
    format!(
        r#"
DECLARE /* culprit */ @waits TABLE(session_id smallint,mode nvarchar(60),resource nvarchar(60),database_id int,entity bigint);
DECLARE @most bigint={MAX_LISTED_LOCKS},@held bigint,@list varchar(10)='unknown';
IF NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests WHERE session_id<>@@SPID AND(wait_type LIKE 'LCK[_]M%' OR wait_type LIKE 'CX%'))
 SET @list='read';
ELSE
BEGIN
{listed}
END;
{probe}SELECT /* culprit */ @list AS list,@held AS locks_held,
 (SELECT cpu_time FROM sys.dm_exec_requests WHERE session_id=@@SPID AND request_id=CURRENT_REQUEST_ID()) AS cpu_ms,
 CAST(w.session_id AS varchar(10)) AS session_id,w.mode,w.resource,
 CASE WHEN w.database_id=DB_ID() THEN {name}
  WHEN w.resource='OBJECT' AND {readable}
  THEN OBJECT_SCHEMA_NAME(w.entity,w.database_id)+'.'+OBJECT_NAME(w.entity,w.database_id) END AS object_name,
 i.name AS index_name
FROM(SELECT 1 AS one) answer LEFT JOIN @waits w ON 1=1
LEFT JOIN sys.partitions p ON w.resource IN('KEY','PAGE','RID','HOBT') AND w.database_id=DB_ID() AND p.hobt_id=w.entity
LEFT JOIN sys.indexes i ON i.object_id=p.object_id AND i.index_id=p.index_id
OPTION(MAXDOP 1,LOOP JOIN)"#,
        listed = if_short_enough(LISTED_WAITS),
        name = changing_modules::name_in_this_database!(
            "CASE WHEN w.resource='OBJECT' THEN w.entity ELSE p.object_id END"
        ),
        probe = changing_modules::probe_names(
            "SELECT w.database_id,w.entity AS object_id FROM @waits w WHERE w.resource='OBJECT' AND w.database_id<>DB_ID()"
        ),
        readable = changing_modules::readable(&named),
    )
}

pub async fn lock_waits(client: &mut impl SqlServerSession) -> Result<ListedLocks<Infallible>> {
    let rows = query(client, &lock_waits_sql()).await?;
    let first = rows.first().ok_or_else(invalid_data)?;
    LockList::read(first)?.require()?;
    let cpu_ms = optional_integer(first, "cpu_ms")?.and_then(|ms| u64::try_from(ms).ok());
    let cost = ReadCost { statements: 1, cpu_ms, ..Default::default() };
    let mut out: Vec<LockWait<Infallible>> = Vec::new();
    for r in rows {
        // The one row that says that nobody waits.
        let Some(session) = r.str("session_id") else { continue };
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
    Ok(ListedLocks { waits: out, cost })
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
