//! What a server wrote into its log about a member that its MySQL group lacks.
//!
//! The list of the group only shows that the member is gone since a time between two reads. The server that keeps the
//! list logs when it can't reach a member any more, when it can again, and when the group takes one out. Culprit reads
//! only these entries and only for that time. Their text names a member by its address. It's compared with the one from
//! the list and never saved.
use crate::{
    invalid,
    member_loss::GroupMemberLoss,
    native_failures::error_log::MysqlErrorLogObservation,
    reads::{NativeEvidenceRow, ReadRow, Shared, Texts, row_integer, row_text},
};
use chrono::{DateTime, Utc};
use culprit_model::{MeasurementScope, ObservationBounds, Result, ids::valid_evidence_key, locate_error, plan::digest};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod answer;
pub use answer::MemberLogAnswer;

pub const MEMBER_LOG_SOURCE: &str = "mysql-group-member-log";
/// A member can come and go many times in an hour. The newest entries say what happened to it last.
pub const MAX_MEMBER_LOG_ENTRIES: usize = 16;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MemberLogEvent {
    /// The server couldn't reach the member any more.
    Unreachable,
    /// It could reach the member again.
    Reachable,
    /// The group took it out. The server logs the same if the member left by itself.
    Removed,
}

impl MemberLogEvent {
    const ALL: [Self; 3] = [Self::Unreachable, Self::Reachable, Self::Removed];

    /// https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html
    const fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "MY-011493",
            Self::Reachable => "MY-011494",
            Self::Removed => "MY-011499",
        }
    }

    fn of_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|event| event.code() == code)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MemberLogEntry {
    pub logged_at: String,
    pub event: MemberLogEvent,
}

/// Which member the log is asked about, and the time of the two reads between which it went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberLogRequest {
    pub address: String,
    pub from: String,
    pub until: String,
}

impl MemberLogRequest {
    /// `None` if the list had no address for the member, because the log knows it only by that.
    pub fn about(loss: &GroupMemberLoss) -> Option<Self> {
        let request = Self {
            address: loss.member.address.clone()?,
            from: loss.listed.observed_at.clone(),
            until: loss.missing.observed_at.clone(),
        };
        (loss.is_valid() && request.is_valid()).then_some(request)
    }

    fn is_valid(&self) -> bool {
        valid_evidence_key(&self.address)
            && ObservationBounds::new(&self.from, &self.until).is_some_and(|between| between.has_positive_duration())
    }

    fn covers(&self, logged_at: &str) -> bool {
        logged_at != self.from
            && ObservationBounds::new(&self.from, &self.until).is_some_and(|between| between.contains(logged_at))
    }

    /// Both ends of the time as the server counts it.
    pub fn microseconds(&self) -> Result<[u64; 2]> {
        let between = ObservationBounds::new(&self.from, &self.until).ok_or_else(invalid)?;
        let counted = |at: DateTime<Utc>| u64::try_from(at.timestamp_micros()).map_err(|_| locate_error!(invalid()));
        Ok([counted(between.start())?, counted(between.end())?])
    }

    /// The entry, if it names this member. A longer address can begin with this one, and an entry can name several
    /// members.
    pub fn decode(&self, row: &impl NativeEvidenceRow) -> Result<Option<MemberLogEntry>> {
        let event = MemberLogEvent::of_code(&row_text(row, "error_code")?).ok_or_else(invalid)?;
        let text = row_text(row, "message")?;
        let mut words = text.split(|sign: char| sign.is_whitespace() || matches!(sign, ',' | '\''));
        if !words.any(|word| word == self.address) {
            return Ok(None);
        }
        let logged = row_integer(row, "logged_microseconds")?;
        let logged_at = MysqlErrorLogObservation::logged_at_from_microseconds(logged)?;
        Ok(Some(MemberLogEntry { logged_at, event }))
    }

    pub fn answer(self, observed_at: String, entries: Vec<MemberLogEntry>) -> Result<GroupMemberLog> {
        let Self { address, from, until } = self;
        let log = GroupMemberLog { address, from, until, observed_at, entries };
        log.is_valid().then_some(log).ok_or_else(invalid)
    }
}

/// Bind the start and the end of the time, the address and the most rows with one more.
pub fn query() -> String {
    // A TIMESTAMP is read as its internal epoch, so no time zone has a part in it.
    let logged = "CAST(UNIX_TIMESTAMP(LOGGED) * 1000000 AS UNSIGNED)";
    let codes = MemberLogEvent::ALL.map(|event| format!("'{}'", event.code())).join(", ");
    format!(
        "SELECT {logged} AS logged_microseconds, ERROR_CODE AS error_code, DATA AS message \
         FROM performance_schema.error_log \
         WHERE ERROR_CODE IN ({codes}) AND {logged} > ? AND {logged} <= ? AND LOCATE(?, DATA) > 0 \
         ORDER BY LOGGED DESC LIMIT ?"
    )
}

/// What the log says about one member in this time, the newest first.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupMemberLog {
    /// Host and port of the member.
    pub address: String,
    pub from: String,
    pub until: String,
    pub observed_at: String,
    pub entries: Vec<MemberLogEntry>,
}

impl GroupMemberLog {
    pub fn request(&self) -> MemberLogRequest {
        MemberLogRequest { address: self.address.clone(), from: self.from.clone(), until: self.until.clone() }
    }

    /// Whether this capture is the read that it says it is.
    pub fn matches_read(&self, execution: &NativeReadContext) -> bool {
        self.is_valid()
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|read| read.contains(&self.observed_at))
    }
}

impl ReadRow for GroupMemberLog {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&("mysql-group-member-log-v1", &self.address, &self.from, &self.until, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        let request = self.request();
        request.is_valid()
            && ObservationBounds::new(&self.until, &self.observed_at).is_some()
            && self.entries.len() <= MAX_MEMBER_LOG_ENTRIES
            && self.entries.iter().all(|entry| request.covers(&entry.logged_at))
            && self
                .entries
                .windows(2)
                .all(|pair| ObservationBounds::new(&pair[1].logged_at, &pair[0].logged_at).is_some())
    }
}

#[cfg(test)]
mod tests;
