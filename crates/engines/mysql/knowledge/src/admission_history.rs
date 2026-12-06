//! Continuity and meaning of the server status counters that describe admission refusals.
use culprit_model::{Counter, NativeIdentity, ObservationBounds, parse_utc_instant, valid_digest};
use culprit_protocol::{CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::operations::GLOBAL_STATUS as SOURCE;
pub const REFUSALS: &str = "Connection_errors_max_connections";
pub const FLUSH_AGE: &str = "Uptime_since_flush_status";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlStatusReading {
    pub value: String,
    pub reference: DiagnosticEvidenceRef,
}

impl MysqlStatusReading {
    fn matches_key(&self, name: &str) -> bool {
        let Ok(expected) = NativeIdentity::new(name).key() else { return false };
        self.reference.is_valid()
            && Counter::parse(&self.value).is_ok()
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, key } if source == SOURCE && key == &expected)
    }

    fn endpoint<'a>(&'a self, at: &'a str) -> CounterEndpoint<'a> {
        CounterEndpoint { at, reference: &self.reference, value: &self.value }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlConnectionRefusalInterval {
    pub member: String,
    pub observed_from: String,
    pub observed_until: String,
    pub before: MysqlStatusReading,
    pub after: MysqlStatusReading,
    pub seconds_since_flush: MysqlStatusReading,
}

impl MysqlConnectionRefusalInterval {
    pub fn guidance(&self) -> String {
        culprit_model::t!("incident.mysql.connection_refusals.action")
    }

    pub fn verification(&self) -> String {
        culprit_model::t!("incident.mysql.connection_refusals.verify")
    }

    pub fn increase(&self) -> Option<u64> {
        if !valid_digest(&self.member)
            || !self.before.matches_key(REFUSALS)
            || !self.after.matches_key(REFUSALS)
            || !self.seconds_since_flush.matches_key(FLUSH_AGE)
            || self.after.reference.capture_ref() != self.seconds_since_flush.reference.capture_ref()
        {
            return None;
        }
        let start = parse_utc_instant(&self.observed_from).ok()?;
        let end = parse_utc_instant(&self.observed_until).ok()?;
        let age = self.seconds_since_flush.value.parse::<i64>().ok()?;
        // SHOW reports whole seconds and the capture clock brackets the query. Even the latest
        // possible reset must predate the start of the first read, including the rounded second.
        let latest_reset = end.timestamp().checked_sub(age)?.checked_add(1)?;
        if !(0..start.timestamp()).contains(&latest_reset) {
            return None;
        }
        self.after.endpoint(&self.observed_until).increase_from(&self.before.endpoint(&self.observed_from), SOURCE)
    }

    pub fn title(&self) -> String {
        let Some(n) = self.increase() else { return String::new() };
        culprit_model::t!(
            "incident.mysql.connection_refusals",
            n = n,
            count = culprit_model::format::digits(n.to_string()),
            from = &self.observed_from,
            until = &self.observed_until
        )
    }
}

#[derive(Clone, Debug)]
pub struct MysqlAdmissionFrame {
    member: String,
    from: String,
    until: String,
    refusals: MysqlStatusReading,
    seconds_since_flush: MysqlStatusReading,
}

impl MysqlAdmissionFrame {
    pub fn from_point(
        member: &str,
        from: &str,
        until: &str,
        refusals: MysqlStatusReading,
        seconds_since_flush: MysqlStatusReading,
    ) -> Self {
        Self { member: member.into(), from: from.into(), until: until.into(), refusals, seconds_since_flush }
    }

    pub fn change(&self, before: &Self) -> Option<MysqlConnectionRefusalInterval> {
        if self.member != before.member || !ObservationBounds::new(&before.until, &self.from)?.has_positive_duration() {
            return None;
        }
        let interval = MysqlConnectionRefusalInterval {
            member: self.member.clone(),
            observed_from: before.from.clone(),
            observed_until: self.until.clone(),
            before: before.refusals.clone(),
            after: self.refusals.clone(),
            seconds_since_flush: self.seconds_since_flush.clone(),
        };
        interval.increase().map(|_| interval)
    }

    pub fn contains_after(&self, interval: &MysqlConnectionRefusalInterval) -> bool {
        self.member == interval.member
            && self.until == interval.observed_until
            && self.refusals == interval.after
            && self.seconds_since_flush == interval.seconds_since_flush
            && interval.increase().is_some()
    }
}
