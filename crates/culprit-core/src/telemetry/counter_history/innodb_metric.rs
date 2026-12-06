//! Authenticate the common identity, native clock and coverage of an InnoDB metric row.
use super::{CollectionDescription, INNODB_METRICS, TelemetryRecord};
use crate::ObservationBody;
use crate::telemetry::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet};
use culprit_model::{ObservationBounds, valid_digest};

pub(super) struct InnodbMetric<'a> {
    pub set: &'a NativeCounterSet,
    pub member: &'a str,
    pub observed_at: &'a str,
    pub enabled_at: &'a str,
}

impl<'a> InnodbMetric<'a> {
    pub(super) fn from_record(source: &CollectionDescription, record: &'a TelemetryRecord) -> Option<Self> {
        let TelemetryRecord::Operational(observation) = record else { return None };
        let crate::ObservationBody::CounterSet(set) = &observation.body else { return None };
        let header = source.observation.snapshot()?;
        if observation.source != INNODB_METRICS
            || set.scope != crate::MeasurementScope::Server
            || !set.identity.qualifiers.is_empty()
            || observation.key != set.key().ok()?
            || set.properties.get("enabled")? != "1"
            || !header.sources.iter().any(|c| {
                c.source == observation.source
                    && c.complete_scope
                    && c.state == crate::SourceState::Collected
                    && c.stopped.is_none()
                    && c.error_code.is_none()
            })
        {
            return None;
        }
        let member = set.properties.get("counter_member")?;
        let observed_at = set.properties.get("counter_observed_at")?;
        let enabled_at = set.properties.get("time_enabled")?;
        (valid_digest(member)
            && ObservationBounds::new(&header.observed_from, &header.observed_until)?.contains(observed_at))
        .then_some(Self { set, member, observed_at, enabled_at })
    }

    pub(super) fn count(&self, object: &str, name: &str, nature: CounterNature) -> Option<&'a NativeCounterSample> {
        self.set.counters.iter().find(|sample| {
            sample.key == name
                && sample.native_name == name
                && sample.native_object == object
                && sample.native_instance.is_none()
                && sample.native_type.is_none()
                && sample.scope == self.set.scope
                && sample.unit == CounterUnit::Count
                && sample.nature == nature
        })
    }

    pub(super) fn gauge(&self, object: &str, name: &str) -> Option<&'a str> {
        let sample = self.count(object, name, CounterNature::Gauge)?;
        let MeasurementValue::Integer(value) = &sample.value else { return None };
        (sample.reset == crate::ResetMarker::Unknown).then_some(value)
    }
}
