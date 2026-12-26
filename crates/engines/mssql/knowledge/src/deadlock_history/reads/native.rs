//! Native retained event reads. A successful bounded read does not establish the retention horizon.
use crate::row::{NativeRow, integer, invalid_data, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::UtcPredicate;

use culprit_model::Deadlock;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub const SERVER: &str = "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,DB_NAME() AS db,CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    DatabaseSession,
    SystemHealth,
}
/// Kept private and never serialized. The source graph may contain identities and SQL literals.
pub struct Event {
    pub position: String,
    pub file_id: String,
    pub offset: String,
    pub at: String,
    pub graphs: Vec<Deadlock>,
}

/// What one read found, and which part of its window that covers.
#[derive(Default)]
pub struct Covered {
    pub events: Vec<Event>,
    /// The source has shown that events from before this instant are gone or unread.
    pub retained_from: Option<String>,
    /// The read stopped early and has only what happened before this instant.
    pub read_until: Option<String>,
    /// Where the next read goes on.
    pub next: Option<String>,
}

#[derive(Debug)]
pub struct ReadFailure {
    pub error: culprit_model::Error,
    pub parser: Option<culprit_mssql_portable::plan::XmlFailure>,
}

impl From<culprit_model::Error> for ReadFailure {
    fn from(error: culprit_model::Error) -> Self {
        Self { error, parser: None }
    }
}

pub type EventRead<T> = std::result::Result<T, ReadFailure>;

pub async fn read_with_parser<R: SqlServerSession>(
    io: &mut R,
    origin: Origin,
    database: &str,
    from: &str,
    until: &str,
    limit: usize,
    newest_first: bool,
) -> EventRead<Vec<Event>> {
    if origin == Origin::DatabaseSession {
        return super::database::read_with_parser(io, database, from, until, limit, newest_first).await;
    }
    let original = super::system_health::ConfiguredTarget::read(io).await?;
    let events = original.events_with_parser(io, from, until, limit, newest_first).await?;
    let current = super::system_health::ConfiguredTarget::read(io).await?;
    if !original.confirmed_by(&current) {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error().into());
    }
    Ok(events)
}

pub async fn read_file<R: SqlServerSession>(
    io: &mut R,
    pattern: &str,
    from: &str,
    until: &str,
    limit: usize,
    newest_first: bool,
) -> EventRead<Vec<Event>> {
    let parameters = vec![
        SqlParameter::Integer(limit as i64),
        UtcPredicate::AtOrAfter.text_parameter(from)?,
        UtcPredicate::Before.text_parameter(until)?,
        SqlParameter::Text(pattern.into()),
    ];
    let rows = io.query(&read_sql(newest_first), parameters, limit).await.map_err(ReadError::into_error)?;
    rows.iter().map(decode_with_parser).collect()
}
pub fn read_sql(newest_first: bool) -> String {
    let direction = if newest_first { "DESC" } else { "ASC" };
    // SQL Server 2022 can discard real events when a timestamp predicate is pushed into the XEL reader.
    // Convert the returned timestamp explicitly, as Microsoft's documented system_health example does:
    // https://learn.microsoft.com/sql/relational-databases/system-functions/sys-fn-xe-file-target-read-file-transact-sql
    let timestamp = "CAST(x.timestamp_utc AS datetime2(7))";
    format!(
        "SELECT TOP (@P1) /* culprit */ x.file_name,x.file_offset,CONVERT(varchar(40),{timestamp},127)+'Z' AS at,CAST(x.event_data AS nvarchar(max)) AS event_xml FROM sys.fn_xe_file_target_read_file(@P4,NULL,NULL,NULL) x WHERE x.object_name=N'xml_deadlock_report' AND {timestamp}>=CONVERT(datetime2(7),@P2,127) AND {timestamp}<CONVERT(datetime2(7),@P3,127) ORDER BY {timestamp} {direction},x.file_name {direction},x.file_offset {direction},HASHBYTES('SHA2_256',CAST(x.event_data AS nvarchar(max))) {direction} OPTION(MAXDOP 1)"
    )
}

pub fn decode_with_parser(row: &NativeRow) -> EventRead<Event> {
    let xml = text(row, "event_xml")?;
    let at = canonical_time(&text(row, "at")?)?;
    let offset = integer(row, "file_offset")?;
    if offset < 0 {
        return Err(invalid_data().into());
    }
    let file = text(row, "file_name")?;
    let position =
        digest(&serde_json::to_vec(&("xml_deadlock_report", &file, offset, &at, &xml)).map_err(|_| invalid_data())?);
    let mut parser = None;
    let mut graphs = culprit_mssql_portable::plan::deadlocks::parse_with_time_observed(
        &xml,
        "system_health",
        Some(&at),
        |failure| parser = Some(failure),
    )
    .map_err(|error| ReadFailure { error, parser })?;
    // Content/time/participants can repeat even within one native clock tick. Only this file decoder has
    // the original event position; imported XML retains its independent content identity.
    for (ordinal, graph) in graphs.iter_mut().enumerate() {
        graph.id = digest(
            &serde_json::to_vec(&("mssql-xel-deadlock-occurrence-v1", &position, ordinal))
                .map_err(|_| invalid_data())?,
        );
    }
    // Invalid/unparseable native XML must not look like an empty successful event.
    culprit_mssql_portable::plan::xml::read(&xml, |doc| {
        doc.map(|_| ()).map_err(|failure| ReadFailure {
            error: invalid_data().with_hint(failure.message()),
            parser: Some(failure),
        })
    })?;
    Ok(Event { position, file_id: digest(file.as_bytes()), offset: offset.to_string(), at, graphs })
}

#[cfg(test)]
mod tests;
