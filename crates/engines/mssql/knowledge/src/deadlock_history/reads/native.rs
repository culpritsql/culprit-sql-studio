//! Native retained event reads. A successful bounded read does not establish the retention horizon.
use crate::row::invalid_data;
use chrono::{DateTime, Utc};

use culprit_model::plan::digest;
use culprit_model::{Deadlock, Digest, OriginalDigest};

pub const SERVER: &str = "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,DB_NAME() AS db,CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at";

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

/// Something is missing before this time. What an answer that ends at `end` says of that, and what is left for the next one.
pub(super) fn tell(
    missing: Option<DateTime<Utc>>,
    end: DateTime<Utc>,
) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let told = missing.map(|missing| missing.min(end));
    (told, missing.filter(|_| told < missing))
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
