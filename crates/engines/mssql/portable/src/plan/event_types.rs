//! Extended Events fields describe the supplied native event, never current request or database authority.
use culprit_model::redact::public;
use culprit_model::{
    Result,
    error_detail::CollectionStop,
    plan::{
        ActivityClient, DefinitionPayload, ImportedEventDeadlock, ImportedEventLocation, NativeLogIssue,
        NativeLogProblem,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::native_clock::{canonical_time, digest, unsigned_decimal, valid_local_time};

const MAX_NATIVE_FAILURE_OBSERVATIONS: usize = 4096;

fn position_key(native: &str, position: u32) -> Result<String> {
    let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
    if position as usize >= MAX_NATIVE_FAILURE_OBSERVATIONS {
        return Err(invalid());
    }
    serde_json::to_vec(&(native, position)).map(|bytes| digest(&bytes)).map_err(|_| invalid())
}

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlExtendedEventKind {
    /// An attention can be a client cancel or timeout. The event alone cannot distinguish them.
    Attention {
        native_duration: Option<String>,
    },
    /// Severity includes informational errors; interception is independent of eventual request outcome.
    ErrorReported {
        number: u32,
        severity: u8,
        state: u8,
        intercepted: Option<bool>,
        user_defined: Option<bool>,
    },
    DeadlockReport {
        graphs: u32,
    },
}
impl MssqlExtendedEventKind {
    /// Whether the server knew what each part of the batch means. If it didn't, a value can stand where a name should,
    /// and the masking leaves names readable. The server's own errors of severity 15 are syntax errors, as after the
    /// second apostrophe of `'O'Brien'`. 207 is a column that no table has, as `Mary` in `name = Mary`, and 4104 the
    /// same with a dot, as in an address without quotes. 243 and 4121 miss a type or a function, as in `J.Smith (2)`. With a
    /// comma, as in `Smith, Mary`, there are too many values: 213, 8101 and 10709 in a table, 8144 in a function. 8180
    /// follows them if a driver prepares the statement. SQL Server 2017 to 2025 gave no others for some 40 values without
    /// quotes in 20 places of a batch.
    /// https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-error-severities
    pub fn is_batch_understood(&self) -> bool {
        match *self {
            // From this number on, a program made the error up.
            Self::ErrorReported { number: 50_000.., .. } => true,
            Self::ErrorReported { number, severity, .. } => {
                severity != 15 && !matches!(number, 207 | 213 | 243 | 4104 | 4121 | 8101 | 8144 | 8180 | 10709)
            }
            Self::Attention { .. } | Self::DeadlockReport { .. } => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[engine_owners(fixed = crate::ID)]
pub struct MssqlExtendedEventObservation {
    pub position: u32,
    pub kind: MssqlExtendedEventKind,
    /// The original timestamp attribute, including an offset-free value or absence.
    pub timestamp: Option<String>,
    pub timestamp_utc: Option<String>,
    /// Native actions are optional. These IDs lack member/process/session generations and cannot authorize a read.
    pub event_sequence: Option<String>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
    pub transaction_id: Option<String>,
    pub database_id: Option<String>,
    pub database: Option<String>,
    /// Native client labels are contextual, not an application/service owner mapping.
    pub client: Option<ActivityClient>,
    /// The event's captured sql_text action, not the statement that acquired a resource or caused this event.
    pub statement: DefinitionPayload,
    /// Another record of the same deadlock opens the incident: its graph, or the deadlock history of the same server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub is_told_elsewhere: bool,
}
impl culprit_model::native_failures::NativeFailureEvent for MssqlExtendedEventObservation {
    fn position(&self) -> u32 {
        self.position
    }
    fn valid_event(&self) -> bool {
        self.is_valid()
    }
    fn redact_event(&mut self) {
        self.redact();
    }
}

impl MssqlExtendedEventObservation {
    /// The error of the session whose work the server ended.
    pub fn is_deadlock_error(&self) -> bool {
        matches!(self.kind, MssqlExtendedEventKind::ErrorReported { number: 1205, .. })
    }
    pub fn is_deadlock_graph(&self) -> bool {
        matches!(self.kind, MssqlExtendedEventKind::DeadlockReport { .. })
    }
    pub fn qualified_timestamp(value: &str) -> Option<String> {
        canonical_time(value).ok()
    }
    pub fn key(&self) -> Result<String> {
        position_key("mssql-extended-event-position-v1", self.position)
    }
    pub fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS
            && self.timestamp.as_deref().is_none_or(valid_timestamp)
            && self.timestamp_utc == self.timestamp.as_deref().and_then(Self::qualified_timestamp)
            && self.event_sequence.as_deref().is_none_or(unsigned_decimal)
            && self.session_id.as_deref().is_none_or(native_int)
            && self.request_id.as_deref().is_none_or(native_int)
            && self.transaction_id.as_deref().is_none_or(unsigned_decimal)
            && self.database_id.as_deref().is_none_or(native_int)
            && self
                .database
                .as_deref()
                .is_none_or(|value| !value.is_empty() && value.len() <= 512 && !value.contains('\0'))
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
            && self.statement.is_valid()
            && match &self.statement {
                DefinitionPayload::Available { text, .. } => text.len() <= 64 * 1024,
                DefinitionPayload::Unavailable { .. } => true,
            }
            && match &self.kind {
                MssqlExtendedEventKind::Attention { native_duration } => {
                    native_duration.as_deref().is_none_or(unsigned_decimal)
                }
                MssqlExtendedEventKind::ErrorReported { number, severity, .. } => {
                    (1..=i32::MAX as u32).contains(number) && *severity <= 25
                }
                MssqlExtendedEventKind::DeadlockReport { graphs } => (1..=4096).contains(graphs),
            }
    }
    pub fn redact(&mut self) {
        let Self {
            position,
            kind,
            timestamp,
            timestamp_utc,
            event_sequence,
            session_id,
            request_id,
            transaction_id,
            database_id,
            database,
            client,
            statement,
            is_told_elsewhere,
        } = self;
        public((position, kind, timestamp, timestamp_utc, event_sequence, session_id, request_id, transaction_id));
        public((database_id, database, is_told_elsewhere));
        statement.redact_for_grammar(&crate::GRAMMAR);
        if let Some(client) = client {
            client.hide_secrets();
        }
    }
}

fn valid_timestamp(value: &str) -> bool {
    value.len() <= 64
        && (MssqlExtendedEventObservation::qualified_timestamp(value).is_some()
            || (value.split_once('.').is_none_or(|(_, fraction)| {
                !fraction.is_empty() && fraction.len() <= 9 && fraction.bytes().all(|byte| byte.is_ascii_digit())
            }) && valid_local_time(value)))
}
fn native_int(value: &str) -> bool {
    value.len() <= 10 && value.parse::<i32>().is_ok_and(|number| number >= 0 && number.to_string() == value)
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ExtendedEventsFormat {
    Xel,
    Xml,
}

/// Bounded SQL Server Extended Events decoded from an explicit binary `.xel` or XML artifact.
/// Captured metadata, client labels, and statements are contextual; they establish neither database ownership nor complete history.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[engine_owners(fixed = crate::ID)]
pub struct ExtendedEventsBatch {
    pub format: ExtendedEventsFormat,
    pub records: Vec<MssqlExtendedEventObservation>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
    pub issues: Vec<NativeLogIssue>,
    pub stopped: Option<NativeLogProblem>,
    pub records_examined: u32,
}
