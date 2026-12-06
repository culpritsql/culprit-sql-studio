//! Authenticate the shared record envelope and lend the engine its recorded measurements.
use super::{CollectionDescription, DiagnosticOriginalRow, Result};
use crate::telemetry::{CounterNature, MeasurementValue, TelemetryRecord};
use culprit_mysql_knowledge::{
    admission_history::{AdmissionStatus, MysqlAdmissionFrame, complete_status},
    operations::CounterNature as StatusNature,
};
use culprit_protocol::CollectionStop;

pub use culprit_mysql_knowledge::admission_history::{MysqlConnectionRefusalInterval, MysqlStatusReading};

impl TelemetryRecord {
    pub(in crate::telemetry::counter_history) fn recorded_admission_status(
        &self,
        status: AdmissionStatus,
    ) -> Option<(&str, &str)> {
        let observation = self.operational()?;
        let crate::ObservationBody::CounterSet(set) = &observation.body else { return None };
        if observation.key != set.key().ok()? {
            return None;
        }
        let [sample] = set.counters.as_slice() else { return None };
        let MeasurementValue::Integer(value) = &sample.value else { return None };
        status.from_status(
            &observation.source,
            &set.identity,
            set.scope,
            &set.properties,
            |name, source, unit, nature| {
                let nature = match nature {
                    StatusNature::Cumulative => CounterNature::Cumulative,
                    StatusNature::Gauge => CounterNature::Gauge,
                };
                (sample.scope == set.scope
                    && sample.key == name
                    && sample.native_name == name
                    && sample.native_object == source
                    && sample.native_type.is_none()
                    && sample.native_instance.is_none()
                    && sample.nature == nature
                    && sample.reset == crate::ResetMarker::Unknown
                    && sample.unit == unit)
                    .then_some(value.as_str())
            },
        )
    }
}

pub(in crate::telemetry::counter_history) fn read_admission_frame(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Result<Option<MysqlAdmissionFrame>> {
    let Some(header) = source.observation.snapshot() else { return Ok(None) };
    if !complete_status(&header.sources) {
        return Ok(None);
    }
    let read = |status| {
        let mut matches = rows.iter().filter_map(|row| {
            let (member, value) = row.record.recorded_admission_status(status)?;
            Some((member, MysqlStatusReading { value: value.into(), reference: row.reference.clone() }))
        });
        let first = matches.next();
        if matches.next().is_some() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(first)
    };
    let Some((member, refusals)) = read(AdmissionStatus::Refusals)? else {
        return Ok(None);
    };
    let Some((clock_owner, seconds_since_flush)) = read(AdmissionStatus::FlushAge)? else {
        return Ok(None);
    };
    if clock_owner != member {
        return Ok(None);
    }
    Ok(Some(MysqlAdmissionFrame::from_point(
        member,
        &header.observed_from,
        &header.observed_until,
        refusals,
        seconds_since_flush,
    )))
}
