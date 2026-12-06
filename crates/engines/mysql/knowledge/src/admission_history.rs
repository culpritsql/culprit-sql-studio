//! Continuity and meaning of the server status counters that describe admission refusals.
use std::collections::BTreeMap;

use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, ObservationBounds, SourceState, StateSourceCoverage,
    measurement::CounterUnit, parse_utc_instant, valid_digest,
};
use culprit_protocol::{CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::operations::GLOBAL_STATUS as SOURCE;
pub const REFUSALS: &str = "Connection_errors_max_connections";
pub const FLUSH_AGE: &str = "Uptime_since_flush_status";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AdmissionStatus {
    Refusals,
    FlushAge,
}

impl AdmissionStatus {
    /// The callback selects the sole uninstanced native integer with these measurement semantics.
    pub fn from_status<'a>(
        self,
        source: &str,
        identity: &NativeIdentity,
        scope: MeasurementScope,
        properties: &'a BTreeMap<String, String>,
        counter: impl FnOnce(&str, &str, CounterUnit, crate::operations::CounterNature) -> Option<&'a str>,
    ) -> Option<(&'a str, &'a str)> {
        use crate::operations::CounterNature;
        let (name, unit, nature) = match self {
            Self::Refusals => (REFUSALS, CounterUnit::Count, CounterNature::Cumulative),
            Self::FlushAge => (FLUSH_AGE, CounterUnit::Seconds, CounterNature::Gauge),
        };
        if source != SOURCE
            || identity.id != name
            || !identity.qualifiers.is_empty()
            || scope != MeasurementScope::Server
        {
            return None;
        }
        let member = properties.get("counter_member")?;
        let value = counter(name, SOURCE, unit, nature)?;
        (valid_digest(member) && Counter::parse(value).is_ok()).then_some((member.as_str(), value))
    }
}

pub fn complete_status(sources: &[StateSourceCoverage]) -> bool {
    sources.iter().any(|coverage| {
        coverage.source == SOURCE
            && coverage.complete_scope
            && coverage.state == SourceState::Collected
            && coverage.error_code.is_none()
            && coverage.stopped.is_none()
    })
}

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

    pub fn confirms_after(
        &self,
        sources: &[StateSourceCoverage],
        observed_until: &str,
        reading: Option<(&str, &str)>,
    ) -> bool {
        self.increase().is_some()
            && complete_status(sources)
            && observed_until == self.observed_until
            && reading.is_some_and(|(member, value)| member == self.member && value == self.after.value)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::CounterNature;

    #[test]
    fn status_reading_requires_the_native_owner_scope_and_exact_scalar() {
        let properties = BTreeMap::from([("counter_member".into(), "a".repeat(64))]);
        let id = NativeIdentity::new(REFUSALS);
        let metric = |name: &str, source: &str, unit, nature| {
            assert_eq!(name, REFUSALS);
            assert_eq!(source, SOURCE);
            assert_eq!(unit, CounterUnit::Count);
            assert_eq!(nature, CounterNature::Cumulative);
            Some("18446744073709551615")
        };
        let (_, value) =
            AdmissionStatus::Refusals.from_status(SOURCE, &id, MeasurementScope::Server, &properties, metric).unwrap();
        assert_eq!(value, "18446744073709551615");
        assert!(
            AdmissionStatus::Refusals
                .from_status(SOURCE, &id, MeasurementScope::Database, &properties, metric)
                .is_none()
        );
        assert!(
            AdmissionStatus::FlushAge.from_status(SOURCE, &id, MeasurementScope::Server, &properties, metric).is_none()
        );
        assert!(
            AdmissionStatus::Refusals
                .from_status(SOURCE, &id, MeasurementScope::Server, &properties, |_, _, _, _| Some("01"),)
                .is_none()
        );
    }
}
