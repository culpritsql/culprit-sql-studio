//! Native error-log records retain their source vocabulary; connection numbers never establish a query owner.
use crate::reads::{Flavor, NativeEvidenceRow, row_integer, row_text};
use chrono::{DateTime, Utc};
use culprit_check_kit::incident_limit::{FailureWeight, LoggedFailure, RepeatedFailure};
use culprit_model::{Counter, Error, ErrorCode, MeasurementScope, Result, plan::MAX_NATIVE_FAILURE_OBSERVATIONS};
use culprit_protocol::{
    CollectionStop,
    declared_reads::{AnyRow, NestedTexts, ReadRow, Shared, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_NATIVE_MESSAGE_BYTES: usize = 65_535;
pub const MAX_ROWS: usize = 128;
/// The priority of an entry that can be a trouble.
const ERROR: &str = "Error";

pub const CONTEXT_SQL: &str =
    "SELECT @@GLOBAL.server_uuid AS server_uuid, @@GLOBAL.log_error_services AS log_error_services";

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
    } else if !culprit_model::version_at_least(version, [8, 0, 22]) {
        Availability::UnsupportedVersion
    } else if !instrumentation {
        Availability::InstrumentationDisabled
    } else {
        Availability::Available
    }
}

pub fn unavailable(support: Availability) -> Error {
    let message = match support {
        Availability::UnsupportedProduct => culprit_model::message!("provider.mysql.native_failures.mariadb"),
        Availability::UnsupportedVersion => culprit_model::message!("provider.mysql.native_failures.version"),
        Availability::InstrumentationDisabled => {
            culprit_model::message!("provider.mysql.native_failures.instrumentation")
        }
        Availability::Available => return crate::invalid(),
    };
    Error::new(ErrorCode::Unsupported, message)
}

#[derive(Clone, Copy)]
enum Field {
    Logged,
    Thread,
    Priority,
    ErrorCode,
    Subsystem,
}

impl Field {
    const ALL: [Self; 5] = [Self::Logged, Self::Thread, Self::Priority, Self::ErrorCode, Self::Subsystem];

    fn name(self) -> &'static str {
        match self {
            Self::Logged => "logged_microseconds",
            Self::Thread => "thread_id",
            Self::Priority => "priority",
            Self::ErrorCode => "error_code",
            Self::Subsystem => "subsystem",
        }
    }

    fn projection(self) -> String {
        let native = match self {
            // A TIMESTAMP column is read as its internal epoch directly, without an ambiguous local-time parse.
            // https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_unix-timestamp
            Self::Logged => "CAST(UNIX_TIMESTAMP(LOGGED) * 1000000 AS UNSIGNED)",
            Self::Thread => "THREAD_ID",
            Self::Priority => "PRIO",
            Self::ErrorCode => "ERROR_CODE",
            Self::Subsystem => "SUBSYSTEM",
        };
        format!("{native} AS {}", self.name())
    }
}

/// Bind row limit (`limit + 1`). Free-form `DATA` is deliberately omitted.
///
/// The server keeps up to 5 MB of its log, the oldest entries first. So the errors come before warnings and notes, and of
/// each error the newest entry before the others. Then neither a crowd of notes nor one error that repeats every second
/// hides another error.
pub fn query() -> String {
    let fields = Field::ALL.map(Field::projection).join(", ");
    let is_other = format!("PRIO<>'{ERROR}'");
    format!(
        "SELECT {fields} FROM performance_schema.error_log
        ORDER BY {is_other}, ROW_NUMBER() OVER (PARTITION BY {is_other}, ERROR_CODE ORDER BY LOGGED DESC), LOGGED DESC
        LIMIT ?"
    )
}

pub fn decode(row: &impl NativeEvidenceRow, position: u32) -> Result<MysqlErrorLogObservation> {
    let observation = MysqlErrorLogObservation {
        position,
        logged_at: MysqlErrorLogObservation::logged_at_from_microseconds(row_integer(row, Field::Logged.name())?)?,
        thread_id: row.unsigned(Field::Thread.name())?.map(|value| value.to_string()),
        priority: row_text(row, Field::Priority.name())?,
        error_code: row.native_text(Field::ErrorCode.name())?,
        subsystem: row.native_text(Field::Subsystem.name())?,
        message: None,
    };
    if !observation.is_valid() {
        return Err(crate::invalid());
    }
    Ok(observation)
}

/// The error-log buffer exposes connection identifiers, not Performance Schema thread identifiers.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlErrorLogObservation {
    pub position: u32,
    /// A qualified UTC instant from the native TIMESTAMP value, with at most microsecond precision.
    pub logged_at: String,
    /// Exact unsigned decimal; zero, SQL NULL and a missing generation remain distinct.
    pub thread_id: Option<String>,
    pub priority: String,
    pub error_code: Option<String>,
    pub subsystem: Option<String>,
    /// Free-form messages are omitted by default. Every telemetry export clears them before persistence.
    pub message: Option<String>,
}

impl culprit_model::native_failures::NativeFailureEvent for MysqlErrorLogObservation {
    fn position(&self) -> u32 {
        self.position
    }
    fn valid_event(&self) -> bool {
        self.is_valid()
    }
    fn redact_event(&mut self) {
        self.mask_texts(culprit_mysql_portable::PROFILE.grammar());
    }
}

/// What an entry says on its own if one of it is enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Alarm {
    Damage,
    Crash,
    NoSpace,
    NoMemory,
}

impl Alarm {
    pub(super) fn of(code: &str) -> Option<Self> {
        COUNTS_ONCE.iter().find(|(_, codes)| codes.contains(&code)).map(|(alarm, _)| *alarm)
    }

    fn why(self) -> &'static str {
        match self {
            Self::Damage => "the data may be damaged",
            Self::Crash => "the server crashed",
            Self::NoSpace => "the disk or the table has no space left",
            Self::NoMemory => "the server ran out of memory",
        }
    }
}

/// Entries that say on their own that something is wrong with the data or the server.
/// https://dev.mysql.com/doc/mysql-errors/8.4/en/error-message-elements.html
const COUNTS_ONCE: [(Alarm, &[&str]); 4] = [
    (
        Alarm::Damage,
        &[
            "MY-010237",
            "MY-010238",
            "MY-010239",
            "MY-010407",
            "MY-011063",
            "MY-011906",
            "MY-011937",
            "MY-012519",
            "MY-012523",
            "MY-012531",
            "MY-012960",
            "MY-012965",
            "MY-013139",
            "MY-013143",
            "MY-013535",
            "MY-013598",
            "MY-014047",
            "MY-014048",
        ],
    ),
    (Alarm::Crash, &["MY-012872", "MY-013183"]),
    (Alarm::NoSpace, &["MY-000020", "MY-000035", "MY-012899", "MY-013132", "MY-013133"]),
    (
        Alarm::NoMemory,
        &["MY-000005", "MY-010089", "MY-010090", "MY-010134", "MY-010934", "MY-010935", "MY-012565", "MY-012956"],
    ),
];

impl MysqlErrorLogObservation {
    /// Whether this entry is a trouble, and whether one of its kind is enough for an incident.
    pub fn incident_weight(&self) -> Option<FailureWeight> {
        if self.priority != ERROR {
            return None;
        }
        let code = self.error_code.as_deref().unwrap_or_default();
        Some(match Alarm::of(code) {
            Some(alarm) => FailureWeight::Once(LoggedFailure { why: alarm.why(), error: code.into(), only_at: None }),
            // The entry doesn't name the statement.
            None if !code.is_empty() => {
                FailureWeight::Repeated(RepeatedFailure { error: code.into(), statement: None })
            }
            None => return None,
        })
    }

    /// MySQL LOGGED is TIMESTAMP(6), whose range is narrower than UNIX_TIMESTAMP's argument range.
    pub fn logged_at_from_microseconds(microseconds: u64) -> Result<String> {
        let seconds = microseconds / 1_000_000;
        if !(1..=i32::MAX as u64).contains(&seconds) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        DateTime::<Utc>::from_timestamp(seconds as i64, ((microseconds % 1_000_000) * 1000) as u32)
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

impl ReadRow for MysqlErrorLogObservation {
    /// The read leaves the free-form message out, but a log that somebody imported can have one.
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[],
        asked: &[],
        record: |_, _| {},
        mask: |row, _| {
            let Self { position, logged_at, thread_id, priority, error_code, subsystem, message } = row;
            culprit_model::redact::public((position, logged_at, thread_id, priority, error_code, subsystem));
            *message = None;
        },
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        culprit_model::plan::failure_position_key("mysql-error-log-position-v1", self.position)
    }

    fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS
            && culprit_model::parse_zero_offset(&self.logged_at).is_ok_and(|at| {
                (1..=i64::from(i32::MAX)).contains(&at.timestamp()) && at.timestamp_subsec_nanos() % 1000 == 0
            })
            && self.thread_id.as_deref().is_none_or(|value| Counter::parse(value).is_ok())
            && bounded_label(&self.priority, 32)
            && self.error_code.as_deref().is_none_or(|code| bounded_label(code, 10))
            && self.subsystem.as_deref().is_none_or(|subsystem| bounded_label(subsystem, 7))
            && self.message.as_ref().is_none_or(|message| message.len() <= MAX_NATIVE_MESSAGE_BYTES)
    }
}

fn bounded_label(value: &str, max_characters: usize) -> bool {
    value.len() <= max_characters * 4
        && value.chars().take(max_characters + 1).count() <= max_characters
        && !value.chars().any(char::is_control)
}

pub type MysqlErrorLogSnapshot = culprit_model::native_failures::NativeFailureBatch<MysqlErrorLogObservation>;

#[cfg(test)]
mod tests;
