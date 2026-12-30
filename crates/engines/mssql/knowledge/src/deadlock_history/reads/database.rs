//! Explicitly configured database-scoped deadlock evidence. Never read Azure's internal `dl` session:
//! https://learn.microsoft.com/azure/azure-sql/database/xevent-db-diff-from-svr#best-practices
use super::event_budget;
use super::native::{self, Covered, Event, EventRead, ReadFailure};
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::rights;
use crate::row::{NativeRow, integer, invalid_data, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::coverage::sources::DEADLOCKS;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{Error, ErrorCode, Result, t, valid_digest};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject};
use std::collections::BTreeSet;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The deadlocks of one Azure SQL database, from the event session that somebody made for Culprit.
pub struct DatabaseDeadlocks;

impl DeclaredRecipe for DatabaseDeadlocks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.deadlock-history"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureHistory]),
            statements: |_, _| Ok(vec![native::SERVER.to_owned(), CONFIGURATION.to_owned(), target_sql()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "id": "p1", "host": "private-host", "session": "20" })
    }
}

impl OwnRead for DatabaseDeadlocks {
    const SELECTS: Selects = Selects::DeadlockHistory { late_by_seconds: LATE_BY_SECONDS };
    const SOURCES: &'static [&'static str] = &[DEADLOCKS];
    const READER: Reader = Reader::Deadlocks;
}

fn budget(requested: &CollectionBudget) -> CollectionBudget {
    const READER_QUERIES: u32 = 12;
    event_budget(requested, READER_QUERIES, crate::deadlock_history::DATABASE_RING_EVENTS)
}

pub const SESSION: &str = "culprit_deadlocks";
const MAX_MEMORY_KIB: i64 = 1024;
const MAX_EVENTS: usize = crate::deadlock_history::DATABASE_RING_EVENTS as usize;
/// The session has to hand over its events within five seconds, and a window ends ten seconds ago.
pub const LATE_BY_SECONDS: u32 = 0;
pub const MAX_XML_BYTES: i64 = 4 * 1024 * 1024;
// Across consecutive reads of one active XE session, create_time can move by two SQL datetime
// ticks. A stop/start can reuse its address. Require the original address and bound clock drift
// to three ticks, independently of exact event time, native counters and catalog identity.
const SESSION_CLOCK_TOLERANCE_MICROS: i64 = 10_000;

// Read configuration before requesting target_data. The required explicit target limits bound the source,
// rather than assuming a TOP clause or a client timeout bounds serialization of an arbitrary ring buffer.
// The XE catalogs are expensive virtual views. Skip them for a stopped or missing session and
// visit each once for a running session. Count all definitions before accepting the named ones.
pub const CONFIGURATION: &str = r#"/* culprit */
IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_database_sessions WHERE name=@P1) RETURN;
SELECT TOP (2) /* culprit */ c.event_session_id,e.event_id,t.target_id,
 LOWER(CONVERT(varchar(64),HASHBYTES('SHA2_256',s.address),2)) AS session_key,
 CONVERT(varchar(40),CAST(s.create_time AS datetime2(7)),126) AS created,
 f.memory_kib,f.maximum_events
FROM sys.database_event_sessions c
JOIN sys.dm_xe_database_sessions s ON s.name=c.name
CROSS APPLY (
 SELECT MAX(CASE WHEN package=N'sqlserver' AND name=N'database_xml_deadlock_report'
   AND predicate IS NULL THEN event_id END) AS event_id
 FROM sys.database_event_session_events WHERE event_session_id=c.event_session_id HAVING COUNT_BIG(*)=1
) e
CROSS APPLY (
 SELECT MAX(CASE WHEN package=N'package0' AND name=N'event_sequence' THEN event_id END) AS event_id
 FROM sys.database_event_session_actions WHERE event_session_id=c.event_session_id HAVING COUNT_BIG(*)=1
) a
CROSS APPLY (
 SELECT MAX(CASE WHEN package=N'package0' AND name=N'ring_buffer' THEN target_id END) AS target_id
 FROM sys.database_event_session_targets WHERE event_session_id=c.event_session_id HAVING COUNT_BIG(*)=1
) t
CROSS APPLY (
 SELECT MIN(object_id) AS target_id,
  MAX(CASE WHEN name=N'max_memory' THEN TRY_CONVERT(bigint,value) END) AS memory_kib,
  MAX(CASE WHEN name=N'max_events_limit' THEN TRY_CONVERT(bigint,value) END) AS maximum_events
 FROM sys.database_event_session_fields WHERE event_session_id=c.event_session_id
 HAVING COUNT_BIG(*)=2 AND MIN(object_id)=MAX(object_id)
) f
WHERE c.name=@P1 AND c.startup_state=1 AND c.max_memory=2048 AND c.max_dispatch_latency=5000
 AND c.event_retention_mode_desc=N'ALLOW_SINGLE_EVENT_LOSS' AND c.memory_partition_mode_desc=N'NONE'
 AND c.track_causality=0 AND c.max_event_size=0
 AND e.event_id=a.event_id AND t.target_id=f.target_id
 AND f.memory_kib IS NOT NULL AND f.maximum_events IS NOT NULL
OPTION(MAXDOP 1)"#;

pub fn target_sql() -> String {
    // Replacing a target on a running session changes its catalog ID even when its address
    // and clock survive. Bind both definitions without rescanning actions or target fields.
    format!(
        r#"SELECT TOP (2) /* culprit */ s.dropped_event_count,s.dropped_buffer_count,t.execution_count,
 DATALENGTH(t.target_data) AS target_bytes,
 CASE WHEN DATALENGTH(t.target_data)<=@P4 THEN t.target_data END AS target_xml
FROM sys.dm_xe_database_sessions s
JOIN sys.dm_xe_database_session_targets t ON t.event_session_address=s.address
JOIN sys.database_event_sessions c ON c.name=s.name
JOIN sys.database_event_session_events e ON e.event_session_id=c.event_session_id AND e.event_id=@P6
JOIN sys.database_event_session_targets ct ON ct.event_session_id=c.event_session_id AND ct.target_id=@P7
WHERE s.name=@P1 AND c.event_session_id=@P2
 AND LOWER(CONVERT(varchar(64),HASHBYTES('SHA2_256',s.address),2))=@P3
 AND ABS(DATEDIFF_BIG(MICROSECOND,CAST(s.create_time AS datetime2(7)),CONVERT(datetime2(7),@P5,126)))<={SESSION_CLOCK_TOLERANCE_MICROS}
 AND t.target_name=N'ring_buffer' OPTION(MAXDOP 1)"#
    )
}

pub struct ConfiguredSession {
    event_session_id: i64,
    event_id: i64,
    target_id: i64,
    session_key: String,
    created: String,
    maximum_events: usize,
    original: Option<RingWitness>,
}

/// Cumulative counters qualify the observation. They do not identify individual events
/// and cannot prove that the entire requested window was retained.
#[derive(Clone, Copy)]
struct RingWitness {
    executions: i64,
    processed: u64,
    dropped_events: i64,
    dropped_buffers: i64,
    dropped_by_target: u64,
}

impl RingWitness {
    fn read(target: &NativeRow, processed: u64, dropped_by_target: u64) -> Result<Self> {
        Ok(Self {
            executions: integer(target, "execution_count")?,
            processed,
            dropped_events: integer(target, "dropped_event_count")?,
            dropped_buffers: integer(target, "dropped_buffer_count")?,
            dropped_by_target,
        })
    }

    fn verify(self, current: Self) -> Result<()> {
        // A reset or new drop invalidates this read. Ask the scheduler to retry the same
        // window so still-retained graphs remain eligible, even if their positions match.
        if current.executions < self.executions
            || current.processed < self.processed
            || current.dropped_events != self.dropped_events
            || current.dropped_buffers != self.dropped_buffers
            || current.dropped_by_target != self.dropped_by_target
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    fn observed_loss(self, retained: u64) -> bool {
        self.processed > retained || self.dropped_events > 0 || self.dropped_buffers > 0 || self.dropped_by_target > 0
    }
}

impl ConfiguredSession {
    pub async fn probe<R: SqlServerSession>(io: &mut R) -> Result<Option<Self>> {
        let configuration = io
            .query(CONFIGURATION, vec![SqlParameter::Text(SESSION.into())], 2)
            .await
            .map_err(ReadError::into_error)?;
        let [configuration] = configuration.as_slice() else {
            return Ok(None);
        };
        let memory = integer(configuration, "memory_kib")?;
        let maximum_events = integer(configuration, "maximum_events")?;
        if !(1..=MAX_MEMORY_KIB).contains(&memory) || !(1..=MAX_EVENTS as i64).contains(&maximum_events) {
            return Ok(None);
        }
        let session_key = text(configuration, "session_key")?;
        if !valid_digest(&session_key) {
            return Err(invalid_data());
        }
        Ok(Some(Self {
            event_session_id: integer(configuration, "event_session_id")?,
            event_id: integer(configuration, "event_id")?,
            target_id: integer(configuration, "target_id")?,
            session_key,
            created: crate::sql_time::native_time(&text(configuration, "created")?)?,
            maximum_events: maximum_events as usize,
            original: None,
        }))
    }

    pub(super) async fn events<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        database_identity: &str,
        from: &str,
        until: &str,
    ) -> EventRead<Covered> {
        let rows = io
            .query(
                &target_sql(),
                vec![
                    SqlParameter::Text(SESSION.into()),
                    SqlParameter::Integer(self.event_session_id),
                    SqlParameter::Text(self.session_key.clone()),
                    SqlParameter::Integer(MAX_XML_BYTES),
                    SqlParameter::Text(self.created.clone()),
                    SqlParameter::Integer(self.event_id),
                    SqlParameter::Integer(self.target_id),
                ],
                2,
            )
            .await
            .map_err(ReadError::into_error)?;
        let [target] = rows.as_slice() else { return Err(CollectionStop::SourceChanged.error().into()) };
        let bytes = integer(target, "target_bytes")?;
        if bytes > MAX_XML_BYTES {
            return Err(CollectionStop::ByteLimit.error().into());
        }
        let xml = text(target, "target_xml")?;
        if xml.len() > MAX_XML_BYTES as usize {
            return Err(CollectionStop::ByteLimit.error().into());
        }
        if bytes as usize != xml.encode_utf16().count() * 2 {
            return Err(invalid_data().into());
        }
        // The native clock is a read guard only. Including its jitter in the digest would
        // publish the same sequence/time/XML more than once in overlapping collection windows.
        let source = digest(
            &serde_json::to_vec(&(
                database_identity,
                SESSION,
                self.event_session_id,
                self.event_id,
                self.target_id,
                &self.session_key,
            ))
            .map_err(|_| invalid_data())?,
        );
        let (mut covered, current) = decode_with_parser(&xml, target, &source, from, until, self.maximum_events)?;
        match self.original {
            Some(original) => original.verify(current)?,
            None => self.original = Some(current),
        }
        covered.events.sort_by(|a, b| (&a.at, a.offset.len(), &a.offset).cmp(&(&b.at, b.offset.len(), &b.offset)));
        Ok(covered)
    }
}

pub async fn read_with_parser<R: SqlServerSession>(
    io: &mut R,
    database: &str,
    from: &str,
    until: &str,
    limit: usize,
    newest_first: bool,
) -> EventRead<Vec<Event>> {
    let mut session = ConfiguredSession::probe(io).await?.ok_or_else(setup_required)?;
    let mut events = session.events(io, database, from, until).await?.events;
    if newest_first {
        events.reverse();
    }
    events.truncate(limit);
    Ok(events)
}

fn setup_required() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.deadlocks.session_required"))
}

fn count(value: Option<&str>) -> Result<u64> {
    value
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .ok_or_else(invalid_data)
}

fn only<T>(mut values: impl Iterator<Item = T>) -> Result<T> {
    let first = values.next().ok_or_else(invalid_data)?;
    if values.next().is_some() {
        return Err(invalid_data());
    }
    Ok(first)
}

fn decode_with_parser(
    xml: &str,
    target: &NativeRow,
    source: &str,
    from: &str,
    until: &str,
    maximum_events: usize,
) -> EventRead<(Covered, RingWitness)> {
    let from = culprit_model::parse_utc_instant(from).map_err(|_| invalid_data())?;
    let until = culprit_model::parse_utc_instant(until).map_err(|_| invalid_data())?;
    if from >= until {
        return Err(invalid_data().into());
    }
    let mut parser = None;
    culprit_mssql_portable::plan::xml::read(xml, |document| {
        let document = document.map_err(|failure| {
            parser = Some(failure);
            invalid_data().with_hint(failure.message())
        })?;
        let root = document.root_element();
        if !root.has_tag_name("RingBufferTarget") {
            return Err(invalid_data());
        }
        match root.attribute("truncated") {
            Some("0") => {}
            Some("1") => return Err(CollectionStop::ByteLimit.error()),
            _ => return Err(invalid_data()),
        }
        let expected = count(root.attribute("eventCount"))?;
        if expected > maximum_events as u64 {
            return Err(CollectionStop::RowLimit.error());
        }
        let witness = RingWitness::read(
            target,
            count(root.attribute("totalEventsProcessed"))?,
            count(root.attribute("droppedCount"))?,
        )?;
        let nodes = || root.children().filter(|node| node.is_element());
        if witness.processed < expected || nodes().count() as u64 != expected {
            return Err(invalid_data());
        }
        let label = super::database_session();
        let mut sequences = BTreeSet::new();
        let mut events = Vec::new();
        let mut retained_before_window = false;
        for node in nodes() {
            if !node.has_tag_name("event")
                || node.attribute("name") != Some("database_xml_deadlock_report")
                || node.attribute("package") != Some("sqlserver")
            {
                return Err(invalid_data());
            }
            let at = canonical_time(node.attribute("timestamp").ok_or_else(invalid_data)?)?;
            let action = only(node.children().filter(|node| node.has_tag_name("action")))?;
            if action.attribute("name") != Some("event_sequence") || action.attribute("package") != Some("package0") {
                return Err(invalid_data());
            }
            let sequence = count(only(action.children().filter(|node| node.has_tag_name("value")))?.text())?;
            if !sequences.insert(sequence) {
                return Err(invalid_data());
            }
            let time = culprit_model::parse_utc_instant(&at).map_err(|_| invalid_data())?;
            retained_before_window |= time < from;
            if time < from || time >= until {
                continue;
            }
            let native_xml = &xml[node.range()];
            let report = only(
                node.children()
                    .filter(|node| node.has_tag_name("data") && node.attribute("name") == Some("xml_report")),
            )?;
            let value = only(report.children().filter(|node| node.has_tag_name("value")))?;
            let proof = Event::proof(&(source, sequence, &at, native_xml))?;
            let graphs = value
                .descendants()
                .filter(|node| node.has_tag_name("deadlock"))
                .map(|node| {
                    culprit_mssql_portable::plan::deadlocks::parse_deadlock_node(node, &label, Some(at.clone()))
                        .ok_or_else(invalid_data)
                })
                .collect::<Result<Vec<_>>>()?;
            if graphs.is_empty() {
                return Err(invalid_data());
            }
            events.push(Event { proof, file_id: source.to_owned(), offset: sequence.to_string(), at, graphs });
        }
        // A cumulative drop or overwrite predating the window must not suppress future
        // observations. Without an event from before the window, loss may have taken its beginning:
        // all of it if nothing is left, else the time before the oldest event.
        let mut retained_from = None;
        if !retained_before_window && witness.observed_loss(expected) {
            let oldest = events.iter().min_by_key(|event: &&Event| &event.at);
            retained_from = Some(oldest.ok_or_else(|| CollectionStop::RetentionGap.error())?.at.clone());
        }
        Ok((Covered { events, retained_from, ..Default::default() }, witness))
    })
    .map_err(|error| ReadFailure { error, parser })
}

#[cfg(test)]
mod tests;
