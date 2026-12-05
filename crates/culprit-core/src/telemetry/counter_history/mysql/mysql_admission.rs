//! Native global status supplies both the count of capacity refusals and a lower bound on the age of its last reset.
use super::*;
use culprit_protocol::CounterEndpoint;

const SOURCE: &str = "global-status";
const REFUSALS: &str = "Connection_errors_max_connections";
const FLUSH_AGE: &str = "Uptime_since_flush_status";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MysqlStatusReading {
    pub value: String,
    pub reference: DiagnosticEvidenceRef,
}

impl MysqlStatusReading {
    fn matches_key(&self, name: &str) -> bool {
        let Ok(expected) = NativeIdentity::new(name).key() else { return false };
        self.reference.is_valid()
            && exact_counter(&self.value)
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, key } if source == SOURCE && key == &expected)
    }

    fn endpoint<'a>(&'a self, at: &'a str) -> CounterEndpoint<'a> {
        CounterEndpoint { at, reference: &self.reference, value: &self.value }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MysqlConnectionRefusalInterval {
    pub member: String,
    pub observed_from: String,
    pub observed_until: String,
    pub before: MysqlStatusReading,
    pub after: MysqlStatusReading,
    pub seconds_since_flush: MysqlStatusReading,
}

impl MysqlConnectionRefusalInterval {
    pub fn increase(&self) -> Option<u64> {
        if !valid_digest(&self.member)
            || !self.before.matches_key(REFUSALS)
            || !self.after.matches_key(REFUSALS)
            || !self.seconds_since_flush.matches_key(FLUSH_AGE)
            || self.after.reference.capture_ref() != self.seconds_since_flush.reference.capture_ref()
        {
            return None;
        }
        let start = identity::parse_utc_instant(&self.observed_from).ok()?;
        let end = identity::parse_utc_instant(&self.observed_until).ok()?;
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
        crate::t!(
            "incident.mysql.connection_refusals",
            n = n,
            count = crate::format::digits(n.to_string()),
            from = &self.observed_from,
            until = &self.observed_until
        )
    }

    pub(in crate::telemetry::counter_history) fn matches_after(
        &self,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        self.increase().is_some()
            && complete_status(source)
            && source.observation.snapshot().is_some_and(|header| header.observed_until == self.observed_until)
            && status_value(row, REFUSALS, CounterNature::Cumulative, CounterUnit::Count)
                .is_some_and(|(member, value)| member == self.member && value == self.after.value)
    }
}

fn complete_status(source: &CollectionDescription) -> bool {
    source.observation.snapshot().is_some_and(|header| {
        header.sources.iter().any(|coverage| {
            coverage.source == SOURCE
                && coverage.complete_scope
                && coverage.state == crate::SourceState::Collected
                && coverage.error_code.is_none()
                && coverage.stopped.is_none()
        })
    })
}

fn status_value<'a>(
    row: &'a TelemetryRecord,
    name: &str,
    nature: CounterNature,
    unit: CounterUnit,
) -> Option<(&'a str, &'a str)> {
    let TelemetryRecord::Operational(observation) = row else { return None };
    if observation.source != SOURCE {
        return None;
    }
    let crate::ObservationBody::CounterSet(set) = &observation.body else { return None };
    if set.identity.id != name {
        return None;
    }
    let [sample] = set.counters.as_slice() else { return None };
    let MeasurementValue::Integer(value) = &sample.value else { return None };
    let member = set.properties.get("counter_member")?;
    (observation.key == set.key().ok()?
        && set.identity.qualifiers.is_empty()
        && set.scope == crate::MeasurementScope::Server
        && sample.scope == set.scope
        && sample.key == name
        && sample.native_name == name
        && sample.native_object == SOURCE
        && sample.native_type.is_none()
        && sample.native_instance.is_none()
        && sample.nature == nature
        && sample.reset == crate::ResetMarker::Unknown
        && sample.unit == unit
        && valid_digest(member)
        && exact_counter(value))
    .then_some((member, value))
}

#[derive(Clone, Debug)]
pub(in crate::telemetry::counter_history) struct MysqlAdmissionFrame {
    member: String,
    from: String,
    until: String,
    refusals: MysqlStatusReading,
    seconds_since_flush: MysqlStatusReading,
}

impl MysqlAdmissionFrame {
    pub(in crate::telemetry::counter_history) fn read(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        if !complete_status(source) {
            return Ok(None);
        }
        let read = |name, nature, unit| {
            let mut matches = rows.iter().filter_map(|row| {
                let (member, value) = status_value(row.record, name, nature, unit)?;
                Some((member, MysqlStatusReading { value: value.into(), reference: row.reference.clone() }))
            });
            let first = matches.next();
            if matches.next().is_some() {
                return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
            }
            Ok(first)
        };
        let Some((member, refusals)) = read(REFUSALS, CounterNature::Cumulative, CounterUnit::Count)? else {
            return Ok(None);
        };
        let Some((clock_owner, seconds_since_flush)) = read(FLUSH_AGE, CounterNature::Gauge, CounterUnit::Seconds)?
        else {
            return Ok(None);
        };
        if clock_owner != member {
            return Ok(None);
        }
        let header =
            source.observation.snapshot().ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(Some(Self {
            member: member.into(),
            from: header.observed_from.clone(),
            until: header.observed_until.clone(),
            refusals,
            seconds_since_flush,
        }))
    }

    pub(in crate::telemetry::counter_history) fn change(
        &self,
        before: &Self,
    ) -> Option<MysqlConnectionRefusalInterval> {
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

    pub(in crate::telemetry::counter_history) fn contains_after(
        &self,
        interval: &MysqlConnectionRefusalInterval,
    ) -> bool {
        self.member == interval.member
            && self.until == interval.observed_until
            && self.refusals == interval.after
            && self.seconds_since_flush == interval.seconds_since_flush
            && interval.increase().is_some()
    }
}
