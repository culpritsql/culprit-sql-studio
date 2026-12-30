//! Native retained event reads. A successful bounded read does not establish the retention horizon.
use crate::row::{NativeRow, integer, invalid_data, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::UtcPredicate;

use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{Deadlock, Digest, OriginalDigest};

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
    /// Shows that two reads found the same event unchanged. It covers the statements, so it isn't a name of the event.
    pub proof: OriginalDigest,
    pub file_id: String,
    pub offset: String,
    pub at: String,
    pub graphs: Vec<Deadlock>,
}

impl Event {
    /// Covers everything that the source gave for the event, and where it stands there.
    pub(super) fn proof(source: &(impl serde::Serialize + ?Sized)) -> culprit_model::Result<OriginalDigest> {
        Digest::json(source).map(OriginalDigest::from).map_err(|_| invalid_data())
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = &str> {
        self.graphs.iter().map(|graph| graph.id.as_str())
    }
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
    let offset = integer(row, "file_offset")?;
    if offset < 0 {
        return Err(invalid_data().into());
    }
    decode(&text(row, "file_name")?, offset, canonical_time(&text(row, "at")?)?, &text(row, "event_xml")?)
}

/// One event of a file, with the time that the file has for it.
pub(super) fn decode(file: &str, offset: i64, at: String, xml: &str) -> EventRead<Event> {
    let proof = Event::proof(&("xml_deadlock_report", file, offset, &at, xml))?;
    let mut parser = None;
    let graphs =
        culprit_mssql_portable::plan::deadlocks::parse_with_time_observed(xml, "system_health", Some(&at), |failure| {
            parser = Some(failure)
        })
        .map_err(|error| ReadFailure { error, parser })?;
    // Invalid/unparseable native XML must not look like an empty successful event.
    culprit_mssql_portable::plan::xml::read(xml, |doc| {
        doc.map(|_| ()).map_err(|failure| ReadFailure {
            error: invalid_data().with_hint(failure.message()),
            parser: Some(failure),
        })
    })?;
    Ok(Event { proof, file_id: digest(file.as_bytes()), offset: offset.to_string(), at, graphs })
}

#[cfg(test)]
mod tests;
