//! One failure of the server log, as every engine of the family writes it. It retains native conditions and local context,
//! not query ownership.
use super::FailureKind;
use culprit_model::redact::public;
use culprit_model::{
    EngineId, EngineOwners, GrammarProfile, MeasurementScope, Result, SharedResourceKind,
    i18n::Message,
    plan::{
        ActivityClient, DefinitionPayload, MAX_NATIVE_FAILURE_OBSERVATIONS, deadlock::Deadlock, failure_position_key,
    },
    time::canonical_time,
};
use culprit_protocol::{
    DefinitionContentKind,
    declared_reads::{NestedTexts, ReadRow, Shared, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_TIMESTAMP_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 1024;
pub(super) const MAX_STATEMENT_BYTES: usize = 64 * 1024;

/// What an engine's log says of a deadlock, beside what it says of every failure. It also stands for the engine.
pub trait OwnDeadlock: EngineOwners<EngineId> + Sized {
    /// See [`culprit_model::native_failures::NativeFailureEvent::LOGGED_BY`].
    const LOGGED_BY: SharedResourceKind = SharedResourceKind::Instance;

    /// Who writes the log, as the texts for people name it.
    fn product() -> &'static str;
    fn grammar() -> &'static GrammarProfile;
    /// The code that the application got for this one of the log. An engine says it if its log can have codes of its own.
    fn sql_state(logged: &str) -> &str {
        logged
    }
    /// `None` if the text of the record isn't one that the engine writes.
    fn read(record: &super::LogRecord) -> Option<Self>;
    /// Whether it is a complete one and belongs to this failure.
    fn fits(&self, failure: &LogFailure<Self>) -> bool;
    fn redact(&mut self);
    /// After [`Self::redact`], for somebody who may not see the server.
    fn redact_for_sharing(&mut self);
    /// In the form that every engine has.
    fn graph(&self, failure: &LogFailure<Self>) -> Deadlock;
    /// What it says about how it came to it.
    fn explanation(&self) -> Message;
    /// What this log can't say about any deadlock.
    fn limit() -> Option<Message> {
        None
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed_of = Own)]
pub struct LogFailure<Own> {
    /// Position in supplied capture, not a native occurrence identity across feeds or captures.
    pub position: u32,
    pub timestamp: String,
    /// Only a native explicit UTC/GMT or numeric offset qualifies the raw event time.
    pub timestamp_utc: Option<String>,
    pub sql_state: String,
    pub severity: Option<String>,
    /// Affected database context; this never establishes the hosting resource's database owner.
    pub database: Option<String>,
    pub process_id: Option<String>,
    /// The server's documented quasi-unique session context. Neither field proves an ActivityKey generation.
    pub session_id: Option<String>,
    pub session_start: Option<String>,
    /// CSV and JSON have independent counters; require qualified feed stream/format/incarnation before matching.
    pub session_line_number: Option<String>,
    pub virtual_transaction_id: Option<String>,
    pub transaction_id: Option<String>,
    /// Native writers use signed int64 representation; preserve it without a floating-point conversion.
    pub query_id: Option<String>,
    pub leader_process_id: Option<String>,
    pub backend_type: Option<String>,
    pub client: ActivityClient,
    pub statement: DefinitionPayload,
    pub deadlock: Option<Own>,
}
impl<Own: OwnDeadlock> culprit_model::native_failures::NativeFailureEvent for LogFailure<Own> {
    const LOGGED_BY: SharedResourceKind = Own::LOGGED_BY;

    fn position(&self) -> u32 {
        self.position
    }
    fn valid_event(&self) -> bool {
        self.is_valid()
    }
    fn redact_event(&mut self) {
        self.redact();
    }
    fn redact_event_for_sharing(&mut self) {
        self.redact_for_sharing();
    }
}

/// Unknown/named time zones remain unqualified. Do not reinterpret a local clock as UTC.
pub(super) fn qualified_timestamp(value: &str) -> Option<String> {
    if value.len() > MAX_TIMESTAMP_BYTES {
        return None;
    }
    let candidate = if let Some(utc) = value.strip_suffix(" UTC").or_else(|| value.strip_suffix(" GMT")) {
        format!("{}Z", utc.replacen(' ', "T", 1))
    } else {
        value.replacen(' ', "T", 1)
    };
    // The server has no leap seconds, so a logged second 60 stays native text instead of becoming a moment.
    // https://www.postgresql.org/docs/current/datatype-datetime.html#DATATYPE-TIMEZONES
    canonical_time(&candidate).ok()
}

impl<Own: OwnDeadlock> LogFailure<Own> {
    pub fn kind(&self) -> FailureKind {
        FailureKind::from_sql_state(&self.sql_state)
    }

    pub fn key(&self) -> Result<String> {
        failure_position_key("postgres-structured-log-position-v1", self.position)
    }

    pub fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS
            && native_text(&self.timestamp, MAX_TIMESTAMP_BYTES)
            && self.timestamp_utc == qualified_timestamp(&self.timestamp)
            && valid_failure_code(&self.sql_state)
            && self.severity.as_deref().is_none_or(|value| native_text(value, 128))
            && self.database.as_deref().is_none_or(|value| native_identifier(value, MAX_LABEL_BYTES))
            && self.process_id.as_deref().is_none_or(process_id)
            && self.session_id.as_deref().is_none_or(session_id)
            && self.session_start.as_deref().is_none_or(|value| native_text(value, MAX_TIMESTAMP_BYTES))
            && self.session_line_number.as_deref().is_none_or(positive_line_number)
            && self.virtual_transaction_id.as_deref().is_none_or(virtual_transaction_id)
            && self.transaction_id.as_deref().is_none_or(transaction_id)
            && self.query_id.as_deref().is_none_or(query_id)
            && self.leader_process_id.as_deref().is_none_or(process_id)
            && self.backend_type.as_deref().is_none_or(|value| native_text(value, 128))
            && self.client.is_valid()
            && valid_statement(&self.statement)
            && self.deadlock.as_ref().is_none_or(|graph| self.kind() == FailureKind::Deadlock && graph.fits(self))
    }

    /// The deadlock that this error ended, in the form that every engine has.
    pub fn deadlock_graph(&self) -> Option<Deadlock> {
        Some(self.deadlock.as_ref()?.graph(self))
    }

    /// The parser also accepts localized or extension-defined labels. Share only known severity values
    /// and qualified clocks. The original observation retains native context for a granted display.
    fn redact_for_sharing(&mut self) {
        self.redact();
        self.severity = self.severity.take().filter(|label| {
            matches!(label.as_str(), "ERROR" | "FATAL" | "PANIC" | "WARNING" | "NOTICE" | "INFO" | "LOG" | "DEBUG")
        });
        self.timestamp = self.timestamp_utc.clone().unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into());
        self.session_start = self.session_start.as_deref().and_then(qualified_timestamp);
        if let Some(graph) = &mut self.deadlock {
            graph.redact_for_sharing();
        }
    }

    /// A new field has to say here whether it can hold a value.
    pub fn redact(&mut self) {
        let Self {
            position,
            timestamp,
            timestamp_utc,
            sql_state,
            severity,
            database,
            process_id,
            session_id,
            session_start,
            session_line_number,
            virtual_transaction_id,
            transaction_id,
            query_id,
            leader_process_id,
            backend_type,
            client,
            statement,
            deadlock,
        } = self;
        public((position, timestamp, timestamp_utc, sql_state, severity, database, process_id, session_id));
        public((session_start, session_line_number, virtual_transaction_id, transaction_id, query_id));
        public((leader_process_id, backend_type));
        statement.redact_for_grammar(Own::grammar());
        // A long one can end in the middle of a text, and the masking then closes it.
        statement.cut_to(MAX_STATEMENT_BYTES);
        client.hide_secrets();
        if let Some(deadlock) = deadlock {
            deadlock.redact();
        }
    }
}

impl<Own: OwnDeadlock + 'static> ReadRow for LogFailure<Own> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["statement"],
        asked: &[],
        record: |row, fields| fields.add(DefinitionContentKind::Sql, "statement", &row.statement),
        mask: |row, _| row.redact(),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| match Own::LOGGED_BY {
        SharedResourceKind::Node => MeasurementScope::Node,
        _ => MeasurementScope::Server,
    };

    fn key(&self) -> Result<String> {
        Self::key(self)
    }

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

fn valid_failure_code(code: &str) -> bool {
    code.len() == 5
        && code.bytes().all(|value| value.is_ascii_digit() || value.is_ascii_uppercase())
        && !matches!(&code[..2], "00" | "01" | "02")
}
pub fn native_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}
pub fn native_identifier(value: &str, max_bytes: usize) -> bool {
    // The server permits quoted identifiers containing line breaks; text-only rendering and SQL redaction are
    // separate boundaries. Do not discard a real affected database/relation merely for such a name.
    !value.is_empty() && value.len() <= max_bytes && !value.contains('\0')
}
pub fn process_id(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|number| number >= 0 && number.to_string() == value)
}
fn positive_line_number(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|number| number > 0 && number.to_string() == value)
}
fn transaction_id(value: &str) -> bool {
    value.parse::<u32>().is_ok_and(|number| number.to_string() == value)
}
fn query_id(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|number| number.to_string() == value)
}
fn virtual_transaction_id(value: &str) -> bool {
    value.split_once('/').is_some_and(|(backend, transaction)| transaction_id(backend) && transaction_id(transaction))
}
fn session_id(value: &str) -> bool {
    value.split_once('.').is_some_and(|(start, process)| {
        [start, process].into_iter().all(|part| {
            !part.is_empty()
                && part.len() <= 8
                && part.bytes().all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        })
    })
}
fn valid_statement(payload: &DefinitionPayload) -> bool {
    payload.is_valid()
        && match payload {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_STATEMENT_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}
