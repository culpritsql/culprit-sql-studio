//! Native error-log records retain their source vocabulary; connection numbers never establish a query owner.
use super::*;

/// The error-log buffer exposes connection identifiers, not Performance Schema thread identifiers.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

impl MysqlErrorLogObservation {
    /// MySQL LOGGED is TIMESTAMP(6), whose range is narrower than UNIX_TIMESTAMP's argument range.
    pub fn logged_at_from_microseconds(microseconds: u64) -> Result<String> {
        let seconds = microseconds / 1_000_000;
        if !(1..=i32::MAX as u64).contains(&seconds) {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        DateTime::<Utc>::from_timestamp(seconds as i64, ((microseconds % 1_000_000) * 1000) as u32)
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            .ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn key(&self) -> Result<String> {
        culprit_model::plan::failure_position_key("mysql-error-log-position-v1", self.position)
    }

    pub fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS
            && self.logged_at.len() <= 64
            && DateTime::parse_from_rfc3339(&self.logged_at).is_ok_and(|at| {
                at.offset().local_minus_utc() == 0
                    && (1..=i64::from(i32::MAX)).contains(&at.timestamp())
                    && at.timestamp_subsec_nanos() < 1_000_000_000
                    && at.timestamp_subsec_nanos() % 1000 == 0
            })
            && self.thread_id.as_deref().is_none_or(unsigned_decimal)
            && bounded_label(&self.priority, 32)
            && self.error_code.as_deref().is_none_or(|code| bounded_label(code, 10))
            && self.subsystem.as_deref().is_none_or(|subsystem| bounded_label(subsystem, 7))
            && self.message.as_ref().is_none_or(|message| message.len() <= MAX_NATIVE_MESSAGE_BYTES)
    }

    pub(crate) fn redact(&mut self) {
        self.message = None;
    }
}

native_failure_snapshot!(MysqlErrorLogSnapshot, MysqlErrorLogObservation, crate::engine_ids::MYSQL, |_| {});
