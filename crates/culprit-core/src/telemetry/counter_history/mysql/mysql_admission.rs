//! Authenticate the acquired status counters against the common operational capture.
use super::*;
use culprit_mysql_knowledge::admission_history::{FLUSH_AGE, MysqlAdmissionFrame, REFUSALS, SOURCE};

pub use culprit_mysql_knowledge::admission_history::{MysqlConnectionRefusalInterval, MysqlStatusReading};

pub(in crate::telemetry::counter_history) fn matches_after(
    interval: &MysqlConnectionRefusalInterval,
    source: &CollectionDescription,
    row: &TelemetryRecord,
) -> bool {
    interval.increase().is_some()
        && complete_status(source)
        && source.observation.snapshot().is_some_and(|header| header.observed_until == interval.observed_until)
        && status_value(row, REFUSALS, CounterNature::Cumulative, CounterUnit::Count)
            .is_some_and(|(member, value)| member == interval.member && value == interval.after.value)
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

pub(in crate::telemetry::counter_history) fn read_admission_frame(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Result<Option<MysqlAdmissionFrame>> {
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
    let Some((clock_owner, seconds_since_flush)) = read(FLUSH_AGE, CounterNature::Gauge, CounterUnit::Seconds)? else {
        return Ok(None);
    };
    if clock_owner != member {
        return Ok(None);
    }
    let header =
        source.observation.snapshot().ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(Some(MysqlAdmissionFrame::from_point(
        member,
        &header.observed_from,
        &header.observed_until,
        refusals,
        seconds_since_flush,
    )))
}
