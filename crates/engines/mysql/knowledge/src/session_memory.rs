//! Tracked session allocations are neither execution grants nor process resident memory. A current event is
//! independently observed session context; it does not identify the statement that made an allocation.
use crate::reads::{Flavor, NativeEvidenceRow, row_enabled, row_integer, row_text};
use crate::{capture_dataset::MysqlCaptureDataset, resource_discovery::InstanceRead};
use culprit_check_kit::sections::memory_source_limitation;
use culprit_model::coverage::consistent_source;
use culprit_model::i18n::ReportText;
use culprit_model::identity::{native_properties_valid, valid_activity_label};
use culprit_model::ids::valid_evidence_key;
use culprit_model::reports::memory_participants::{MemoryParticipantExplanation, MemoryParticipantsReport};
use culprit_model::time::{ObservationBounds, canonical_time};
use culprit_model::{
    Counter, Error, ErrorCode, NativeActivityIdentity, NativeIdentity, Result, SharedResourceIdentity, SourceOutcome,
    format, key, locate_error, t,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{CollectionStop, CollectionTarget, DatasetFields, StateSnapshotDescription};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.session_memory.title"));

pub const MAX_SESSION_MEMORY_OBSERVATIONS: usize = 4096;
pub const MAX_ROWS: usize = 128;

pub const SERVER_UUID_SQL: &str = "SELECT @@GLOBAL.server_uuid AS server_uuid";

pub const CONSUMERS_SQL: &str = "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers
             WHERE NAME IN ('global_instrumentation','thread_instrumentation','events_statements_current')";

pub const EVENT_QUERY: &str = "SELECT THREAD_ID AS thread_id, EVENT_ID AS event_id, END_EVENT_ID AS end_event_id,
        TIMER_START AS timer_start, CURRENT_SCHEMA AS database_name, DIGEST AS query_hash,
        NESTING_EVENT_TYPE AS nesting_type,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at
        FROM performance_schema.events_statements_current LIMIT ?";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    UnsupportedProduct,
    UnsupportedVersion,
    InstrumentationDisabled,
}

pub fn availability(flavor: Flavor, version: &str, instrumentation: bool) -> Availability {
    if flavor == Flavor::Mariadb {
        Availability::UnsupportedProduct
    } else if !culprit_model::version_at_least(version, [8, 0, 31]) {
        Availability::UnsupportedVersion
    } else if !instrumentation {
        Availability::InstrumentationDisabled
    } else {
        Availability::Available
    }
}

pub fn unavailable(support: Availability) -> Error {
    let message = match support {
        Availability::Available => return invalid(),
        Availability::InstrumentationDisabled => {
            culprit_model::message!("provider.mysql.session_memory.instrumentation")
        }
        Availability::UnsupportedProduct => culprit_model::message!("provider.mysql.session_memory.mariadb"),
        Availability::UnsupportedVersion => culprit_model::message!("provider.mysql.session_memory.version"),
    };
    Error::new(ErrorCode::Unsupported, message)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumers {
    pub global: bool,
    pub thread: bool,
    pub statements: bool,
}

impl Consumers {
    pub fn memory_enabled(self) -> bool {
        self.global && self.thread
    }
}

pub fn decode_consumers(rows: &[impl NativeEvidenceRow]) -> Result<Consumers> {
    let mut values = BTreeMap::new();
    for row in rows {
        if values.insert(row_text(row, "name")?, row_enabled(row, "enabled")?).is_some() {
            return Err(invalid());
        }
    }
    if values.len() != 3 {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(Consumers {
        global: *values.get("global_instrumentation").ok_or_else(invalid)?,
        thread: *values.get("thread_instrumentation").ok_or_else(invalid)?,
        statements: *values.get("events_statements_current").ok_or_else(invalid)?,
    })
}

pub struct Session {
    pub session: NativeActivityIdentity,
    pub observed_at: String,
    pub instrumented: bool,
    pub current_bytes: Option<String>,
    pub controlled_current_bytes: Option<String>,
    pub high_water_bytes: Option<String>,
    pub controlled_high_water_bytes: Option<String>,
}

pub struct CurrentEvent {
    pub observed_at: String,
    pub request: NativeActivityIdentity,
    pub database: Option<String>,
    pub query_hash: Option<String>,
}

#[derive(Clone, Copy)]
enum ThreadField {
    Thread,
    Connection,
    Type,
    Instrumented,
    Current,
    ControlledCurrent,
    HighWater,
    ControlledHighWater,
    ObservedAt,
}

impl ThreadField {
    const ALL: [Self; 9] = [
        Self::Thread,
        Self::Connection,
        Self::Type,
        Self::Instrumented,
        Self::Current,
        Self::ControlledCurrent,
        Self::HighWater,
        Self::ControlledHighWater,
        Self::ObservedAt,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Thread => "thread_id",
            Self::Connection => "connection_id",
            Self::Type => "thread_type",
            Self::Instrumented => "instrumented",
            Self::Current => "current_bytes",
            Self::ControlledCurrent => "controlled_current_bytes",
            Self::HighWater => "high_water_bytes",
            Self::ControlledHighWater => "controlled_high_water_bytes",
            Self::ObservedAt => "observed_at",
        }
    }

    fn projection(self) -> String {
        let native = match self {
            Self::Thread => "THREAD_ID",
            Self::Connection => "PROCESSLIST_ID",
            Self::Type => "TYPE",
            Self::Instrumented => "INSTRUMENTED",
            Self::Current => "TOTAL_MEMORY",
            Self::ControlledCurrent => "CONTROLLED_MEMORY",
            Self::HighWater => "MAX_TOTAL_MEMORY",
            Self::ControlledHighWater => "MAX_CONTROLLED_MEMORY",
            Self::ObservedAt => "DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')",
        };
        format!("{native} AS {}", self.name())
    }
}

pub fn thread_query() -> String {
    format!(
        "SELECT {} FROM performance_schema.threads LIMIT ?",
        ThreadField::ALL.map(ThreadField::projection).join(", ")
    )
}

pub fn decode_sessions(
    rows: &[impl NativeEvidenceRow],
    own_connection_id: u64,
    memory_enabled: bool,
) -> Result<Vec<Session>> {
    let mut sessions = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        let thread = row_integer(row, ThreadField::Thread.name())?;
        if thread == 0 || !seen.insert(thread) {
            return Err(invalid());
        }
        let thread_type = row_text(row, ThreadField::Type.name())?;
        if !matches!(thread_type.as_str(), "FOREGROUND" | "BACKGROUND") {
            return Err(invalid());
        }
        let Some(connection) = row.unsigned(ThreadField::Connection.name())? else {
            continue;
        };
        // Only this connection's numeric ID is qualified on the current native hosting instance. A cancellation
        // connection reached through the same route can be hosted elsewhere; its number cannot exclude a local row.
        if thread_type != "FOREGROUND" || connection == own_connection_id {
            continue;
        }
        if connection == 0 {
            return Err(invalid());
        }
        let instrumented = row_enabled(row, ThreadField::Instrumented.name())?;
        let measured = instrumented && memory_enabled;
        let value = |field: ThreadField| -> Result<Option<String>> {
            let native = row.unsigned(field.name())?;
            Ok(if measured { native.map(|value| value.to_string()) } else { None })
        };
        sessions.push(Session {
            session: NativeActivityIdentity { id: connection.to_string(), generation: thread.to_string() },
            observed_at: row_text(row, ThreadField::ObservedAt.name())?,
            instrumented,
            current_bytes: value(ThreadField::Current)?,
            controlled_current_bytes: value(ThreadField::ControlledCurrent)?,
            high_water_bytes: value(ThreadField::HighWater)?,
            controlled_high_water_bytes: value(ThreadField::ControlledHighWater)?,
        });
    }
    Ok(sessions)
}

pub fn decode_current_events(
    rows: &[impl NativeEvidenceRow],
    sessions: &[Session],
) -> Result<BTreeMap<String, CurrentEvent>> {
    let eligible: BTreeSet<_> =
        sessions.iter().filter(|row| row.instrumented).map(|row| row.session.generation.clone()).collect();
    let mut seen = BTreeSet::new();
    let mut current = BTreeMap::new();
    for row in rows {
        let thread = row_integer(row, "thread_id")?.to_string();
        let event = row_integer(row, "event_id")?;
        if event == 0 || !seen.insert((thread.clone(), event)) {
            return Err(invalid());
        }
        if !eligible.contains(&thread) || row.unsigned("end_event_id")?.is_some() {
            continue;
        }
        // Only a native top-level event can supply this context. Its inner statements remain unresolved rather
        // than choosing an arbitrary stack row or claiming which statement acquired the session allocations.
        if !matches!(row.native_text("nesting_type")?.as_deref(), None | Some("TRANSACTION")) {
            continue;
        }
        let Some(start) = row.unsigned("timer_start")? else {
            continue;
        };
        let event = CurrentEvent {
            observed_at: row_text(row, "observed_at")?,
            request: NativeActivityIdentity { id: event.to_string(), generation: start.to_string() },
            database: row.native_text("database_name")?,
            query_hash: row.native_text("query_hash")?,
        };
        if current.insert(thread, event).is_some() {
            return Err(invalid());
        }
    }
    Ok(current)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemoryContext {
    pub request: NativeActivityIdentity,
    pub observed_at: String,
    pub database: Option<String>,
    pub query_hash: Option<String>,
}

impl SessionMemoryContext {
    pub fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
            && self.database.as_deref().is_none_or(valid_activity_label)
            && self.query_hash.as_deref().is_none_or(valid_activity_label)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemoryObservation {
    pub source: String,
    pub identity: NativeIdentity,
    pub observed_at: String,
    pub session: NativeActivityIdentity,
    /// Only the native tracking state at this read; it cannot qualify the session's earlier lifetime.
    pub tracking_enabled: bool,
    pub current_bytes: Option<String>,
    pub controlled_current_bytes: Option<String>,
    pub high_water_bytes: Option<String>,
    pub controlled_high_water_bytes: Option<String>,
    pub current_context: Option<SessionMemoryContext>,
    /// Native instrumentation/configuration values retain their names without common interpretation.
    pub native_properties: BTreeMap<String, String>,
}

impl SessionMemoryObservation {
    /// An allocation and its optional current event have separate observation clocks.
    /// A native UUID, when available, binds the thread to the instance that reported it.
    pub(crate) fn belongs_to(&self, instance: &SharedResourceIdentity, bounds: &ObservationBounds) -> bool {
        self.is_valid()
            && matches_instance(&self.identity, instance)
            && bounds.contains(&self.observed_at)
            && self.current_context.as_ref().is_none_or(|context| bounds.contains(&context.observed_at))
    }

    pub fn key(&self) -> Result<String> {
        self.identity.key()
    }

    pub fn is_valid(&self) -> bool {
        let values = [
            &self.current_bytes,
            &self.controlled_current_bytes,
            &self.high_water_bytes,
            &self.controlled_high_water_bytes,
        ];
        valid_evidence_key(&self.source)
            && self.identity.is_valid()
            && self.session.is_valid()
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
            && values.into_iter().flatten().all(|value| Counter::from_native_decimal(value).is_some())
            && (self.tracking_enabled || values.into_iter().all(Option::is_none))
            && self.current_context.as_ref().is_none_or(SessionMemoryContext::is_valid)
            && native_properties_valid(&self.native_properties)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemorySnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub resource: SharedResourceIdentity,
    pub observations: Vec<SessionMemoryObservation>,
}

fn matches_instance(identity: &NativeIdentity, instance: &SharedResourceIdentity) -> bool {
    identity.qualifiers.get("server_uuid").is_none_or(|uuid| uuid == &instance.native.id)
}

pub(crate) fn valid_instance(instance: &SharedResourceIdentity) -> bool {
    crate::instance::is_instance(instance) && matches_instance(&instance.namespace, instance)
}

impl SessionMemorySnapshot {
    /// Only a plain allocation snapshot can supply an unscoped allocation sample.
    pub fn row_verdict<D: From<MysqlCaptureDataset> + PartialEq>(
        target: &CollectionTarget,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        row: Option<&SessionMemoryObservation>,
    ) -> Option<bool> {
        if snapshot.dataset != InstanceRead::SessionMemory.dataset() {
            return None;
        }
        let (CollectionTarget::Shared(instance), [coverage], Some(row)) = (target, snapshot.sources.as_slice(), row)
        else {
            return Some(false);
        };
        Some(
            valid_instance(instance)
                && coverage.source == row.source
                && coverage.admits_row()
                && snapshot.observation_bounds().is_some_and(|bounds| row.belongs_to(instance, &bounds)),
        )
    }

    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else {
            return false;
        };
        let mut keys = BTreeSet::new();
        valid_evidence_key(&self.source)
            && valid_instance(&self.resource)
            && self.observed_from.len() <= 64
            && self.observed_until.len() <= 64
            && self.observations.len() <= MAX_SESSION_MEMORY_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.source == self.source
                    && row.belongs_to(&self.resource, &bounds)
                    && row.key().is_ok_and(|key| keys.insert(key))
            })
    }
}

/// Presentation of MySQL's observed allocation population, independent of execution grants.
pub fn explain(
    observations: &[&SessionMemoryObservation],
    source: Option<&SourceOutcome>,
) -> Result<MemoryParticipantsReport> {
    let mut cases = validate(observations, source)?;
    cases.sort_by(|left, right| left.key.cmp(&right.key));
    let mut limitations = vec![
        ReportText::from(message!("view.session_memory.limit.observation")),
        ReportText::from(message!("view.session_memory.limit.tracked_subset")),
        ReportText::from(message!("view.session_memory.limit.high_water")),
        ReportText::from(message!("view.session_memory.limit.context")),
        ReportText::from(message!("view.session_memory.limitation.monitoring")),
    ];
    if observations.iter().any(|row| !row.tracking_enabled) {
        limitations.push(ReportText::from(message!("view.session_memory.limit.disabled")));
    }
    limitations.extend(memory_source_limitation(source));
    Ok(MemoryParticipantsReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: if observations.is_empty() {
            t!("view.session_memory.summary.empty")
        } else {
            t!(
                "view.session_memory.summary.participants",
                n = observations.len(),
                count = format::count(observations.len() as f64)
            )
        },
        limitations,
        entries: cases.into_iter().map(render).collect(),
        admission_resources: vec![],
    })
}

struct Participant<'a> {
    observation: &'a SessionMemoryObservation,
    key: String,
}

fn validate<'a>(
    observations: &[&'a SessionMemoryObservation],
    source: Option<&SourceOutcome>,
) -> Result<Vec<Participant<'a>>> {
    if observations.len() > MAX_SESSION_MEMORY_OBSERVATIONS
        || !consistent_source(source, observations.iter().map(|row| row.source.as_str()))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    observations
        .iter()
        .map(|observation| {
            if !observation.is_valid() {
                return Err(locate_error!(invalid()));
            }
            let key = observation.key()?;
            if !keys.insert(key.clone()) {
                return Err(locate_error!(invalid()));
            }
            Ok(Participant { observation, key })
        })
        .collect()
}

fn render(participant: Participant<'_>) -> MemoryParticipantExplanation {
    let row = participant.observation;
    let (title, explanation) = if !row.tracking_enabled {
        (message!("view.session_memory.disabled.title"), message!("view.session_memory.disabled.explanation"))
    } else if let Some(bytes) = &row.current_bytes {
        (
            message!("view.session_memory.tracked.title", bytes = MessageValue::Digits(bytes.clone())),
            message!("view.session_memory.tracked.explanation"),
        )
    } else {
        (message!("view.session_memory.unknown.title"), message!("view.session_memory.unknown.explanation"))
    };
    let mut details = vec![explanation];
    details.push(if row.current_context.is_some() {
        message!("view.session_memory.context.observed")
    } else {
        message!("view.session_memory.context.unavailable")
    });
    for (value, message) in [
        (&row.current_bytes, key!("view.session_memory.metric.current")),
        (&row.controlled_current_bytes, key!("view.session_memory.metric.controlled_current")),
        (&row.high_water_bytes, key!("view.session_memory.metric.high_water")),
        (&row.controlled_high_water_bytes, key!("view.session_memory.metric.controlled_high_water")),
    ] {
        if let Some(value) = value {
            details.push(Message::catalog(message, &[("n", MessageValue::Digits(value.clone()))]));
        }
    }
    MemoryParticipantExplanation {
        observation_key: participant.key,
        observation_identity: row.identity.clone(),
        mechanism: None,
        qualified_request: None,
        grant_admission: None,
        title: title.into(),
        explanation: Message::paragraph(details).into(),
        investigation: message!("view.session_memory.investigation").into(),
        verify: message!("view.session_memory.verify").into(),
    }
}

fn invalid() -> Error {
    Error::invalid(t!("view.session_memory.invalid_capture"))
}

#[cfg(test)]
mod tests;
