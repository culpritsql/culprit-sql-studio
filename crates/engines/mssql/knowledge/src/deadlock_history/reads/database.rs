//! Explicitly configured database-scoped deadlock evidence. Never read Azure's internal `dl` session:
//! https://learn.microsoft.com/azure/azure-sql/database/xevent-db-diff-from-svr#best-practices
use super::continued::Newest;
use super::event_budget;
use super::native::{self, Covered, Event, EventRead, ReadFailure};
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::PlainSubject;
use crate::event_files::utc;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::rights;
use crate::row::{NativeRow, integer, invalid_data, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::TICK;
use chrono::{DateTime, Utc};
use culprit_model::coverage::{UnreadLog, sources::DEADLOCKS};
use culprit_model::i18n::MessageValue;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{Error, ErrorCode, Result, i18n::Message, message, parse_utc_instant, t, valid_digest};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The deadlocks of one Azure SQL database, from the event session that somebody made for Culprit.
pub struct DatabaseDeadlocks;

impl DeclaredRecipe for DatabaseDeadlocks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.deadlock-history"),
        version: 5,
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
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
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
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS counted_at,DATALENGTH(t.target_data) AS target_bytes,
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
    dropped: Dropped,
}

/// What the session lost since it started. The server doesn't say when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Dropped {
    events: i64,
    buffers: i64,
    by_target: u64,
}

/// What a read keeps for the next one, so that it can tell whether the session has lost deadlocks since then.
#[derive(Serialize, Deserialize)]
struct Position {
    /// The session counts from 0 again after each start.
    session: String,
    /// Without those that wait for the next read.
    processed: u64,
    dropped: Dropped,
    /// Something is missing before this time, and only the next answer can say so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    missing: Option<DateTime<Utc>>,
}

/// What is in the ring.
struct Ring {
    events: Vec<Event>,
    witness: RingWitness,
    counted_at: DateTime<Utc>,
    /// When each of its events happened, also of those outside the window.
    times: Vec<DateTime<Utc>>,
}

/// What a read of the ring can lack.
struct Lost {
    /// The session began then, or everything older has made room for newer events.
    before: Option<DateTime<Utc>>,
    /// The session dropped events, and nobody knows when.
    has_dropped: bool,
}

impl RingWitness {
    fn read(target: &NativeRow, processed: u64, dropped_by_target: u64) -> Result<Self> {
        Ok(Self {
            executions: integer(target, "execution_count")?,
            processed,
            dropped: Dropped {
                events: integer(target, "dropped_event_count")?,
                buffers: integer(target, "dropped_buffer_count")?,
                by_target: dropped_by_target,
            },
        })
    }

    fn verify(self, current: Self) -> Result<()> {
        // A reset or new drop invalidates this read. Ask the scheduler to retry the same
        // window so still-retained graphs remain eligible, even if their positions match.
        if current.executions < self.executions || current.processed < self.processed || current.dropped != self.dropped
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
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

    /// The deadlocks of this window, no more than there is `room` for. `after` is what the last read kept.
    pub(super) async fn events<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        database_identity: &str,
        window: (DateTime<Utc>, DateTime<Utc>),
        after: Option<&str>,
        room: usize,
    ) -> EventRead<Covered> {
        let (from, until) = window;
        let before = after.and_then(|position| serde_json::from_str::<Position>(position).ok());
        let mut ring = self.ring(io, database_identity, window).await?;
        let known = before.as_ref().filter(|position| position.session == self.run());
        let lost = self.lost(&ring, known)?;
        let Fit { read_until, lost_before } = keep_within(&mut ring.events, room)?;
        let end = read_until.unwrap_or(until);
        let kept = before.as_ref().and_then(|position| position.missing);
        // The session can have dropped one until the moment in which the server counted them, and also in that one.
        let dropped = lost.has_dropped.then_some(ring.counted_at + TICK);
        let (told, missing) = native::tell(kept.max(lost.before).max(lost_before).max(dropped), end);
        let waiting = ring.times.iter().filter(|at| **at >= end).count() as u64;
        let RingWitness { processed, dropped, .. } = ring.witness;
        let next = Position { session: self.run(), processed: processed.saturating_sub(waiting), dropped, missing };
        Ok(Covered {
            events: ring.events,
            retained_from: told.filter(|at| *at > from).map(|at| at.to_rfc3339()),
            read_until: read_until.filter(|at| *at < until).map(|at| at.to_rfc3339()),
            next: Some(serde_json::to_string(&next).map_err(|_| invalid_data())?),
        })
    }

    /// The server counts from 0 again when the session starts, and gives it another address.
    fn run(&self) -> String {
        format!("{} {}", self.created, &self.session_key[..16])
    }

    /// What can be missing. `known` is what a read of the same run of the session kept.
    fn lost(&self, ring: &Ring, known: Option<&Position>) -> Result<Lost> {
        let RingWitness { processed, dropped, .. } = ring.witness;
        let began = parse_utc_instant(&format!("{}Z", self.created)).map_err(|_| invalid_data())?;
        // The ring keeps the newest ones. So if more came than it has, it lost all that are older than those. One that it
        // lost can also have the same time as the oldest one that is left.
        let came = processed.saturating_sub(known.map_or(0, |known| known.processed));
        let oldest = || ring.times.iter().min().copied().unwrap_or(ring.counted_at) + TICK;
        let made_room = (came > ring.times.len() as u64).then(oldest);
        let has_dropped = dropped != known.map_or_else(Dropped::default, |known| known.dropped);
        Ok(Lost { before: Some(began).max(made_room), has_dropped })
    }

    async fn ring<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        database_identity: &str,
        window: (DateTime<Utc>, DateTime<Utc>),
    ) -> EventRead<Ring> {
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
        let mut ring = decode_with_parser(&xml, target, &source, window, self.maximum_events)?;
        match self.original {
            Some(original) => original.verify(ring.witness)?,
            None => self.original = Some(ring.witness),
        }
        ring.events.sort_by(|a, b| (&a.at, a.offset.len(), &a.offset).cmp(&(&b.at, b.offset.len(), &b.offset)));
        Ok(ring)
    }
}

/// What there is no room for.
#[derive(Default)]
struct Fit {
    /// The deadlocks since then wait for the next read.
    read_until: Option<DateTime<Utc>>,
    /// One moment alone has too many. Nobody gets the rest of those, so something is missing before this time.
    lost_before: Option<DateTime<Utc>>,
}

/// Leaves the oldest deadlocks that somebody has room for.
fn keep_within(events: &mut Vec<Event>, room: usize) -> Result<Fit> {
    let Some(border) = events.get(room).map(|event| event.at.clone()) else { return Ok(Fit::default()) };
    let at = parse_utc_instant(&border).map_err(|_| invalid_data())?;
    if events[0].at < border {
        events.retain(|event| event.at < border);
        return Ok(Fit { read_until: Some(at), lost_before: None });
    }
    events.truncate(room);
    let next = Some(at + TICK);
    Ok(Fit { read_until: next, lost_before: next })
}

/// The newest deadlocks of this window first, for somebody who looks at them now. Nobody goes on where that read ended, so
/// the second value says what the session has lost since it started.
pub(super) async fn read_with_parser<R: SqlServerSession>(
    io: &mut R,
    database: &str,
    window: (DateTime<Utc>, DateTime<Utc>),
) -> EventRead<(Newest, Option<Message>)> {
    let mut session = ConfiguredSession::probe(io).await?.ok_or_else(setup_required)?;
    let ring = session.ring(io, database, window).await?;
    let Lost { before, has_dropped } = session.lost(&ring, None)?;
    let mut events = ring.events;
    events.reverse();
    let unread = before.filter(|before| *before > window.0).map(|before| UnreadLog::Before { time: utc(before) });
    let started = MessageValue::Timestamp(format!("{}Z", session.created));
    let dropped = has_dropped.then(|| message!("provider.mssql.deadlocks.database_session_lost", time = started));
    Ok((Newest { events, unread }, dropped))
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
    (from, until): (DateTime<Utc>, DateTime<Utc>),
    maximum_events: usize,
) -> EventRead<Ring> {
    let counted_at = canonical_time(&text(target, "counted_at")?)?;
    let counted_at = parse_utc_instant(&counted_at).map_err(|_| invalid_data())?;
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
        let mut times = Vec::new();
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
            let time = parse_utc_instant(&at).map_err(|_| invalid_data())?;
            times.push(time);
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
        Ok(Ring { events, witness, counted_at, times })
    })
    .map_err(|error| ReadFailure { error, parser })
}

#[cfg(test)]
mod tests;
