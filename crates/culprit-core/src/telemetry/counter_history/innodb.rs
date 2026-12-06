//! Bind a verified operational row to its engine-owned counter epoch.
use super::{
    CollectionDescription, DiagnosticOriginalRow, DiagnosticSourceKind, INNODB_METRICS, InnodbWaitInterval,
    InnodbWaitReading, ProviderIncidentSource, Result, TelemetryRecord, diagnostic_original_source_kind,
    innodb_metric::InnodbMetric,
};
use crate::telemetry::{CounterNature, MeasurementValue, exact_counter};
use culprit_mysql_knowledge::innodb_waits::{InnodbWaitEpoch, InnodbWaitReadings};

pub(super) fn matches_after(
    interval: &InnodbWaitInterval,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> bool {
    let row = DiagnosticOriginalRow { reference: &interval.after.reference, record };
    diagnostic_original_source_kind(source)
        == Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::MysqlOperational))
        && read(source, &row).is_some_and(|(epoch, point)| interval.matches_reading(&epoch, &point))
}

fn read(
    source: &CollectionDescription,
    row: &DiagnosticOriginalRow<'_>,
) -> Option<(InnodbWaitEpoch, InnodbWaitReading)> {
    let metric = InnodbMetric::from_record(source, row.record)?;
    let sample = metric.count(INNODB_METRICS, "count_reset", CounterNature::Cumulative)?;
    let crate::ResetMarker::At(reset) = &sample.reset else { return None };
    let MeasurementValue::Integer(value) = &sample.value else { return None };
    let epoch = InnodbWaitEpoch::from_metric(&metric.set.identity.id, &metric.set.properties, reset)?;
    exact_counter(value).then(|| {
        (
            epoch,
            InnodbWaitReading {
                observed_at: metric.observed_at.into(),
                value: value.clone(),
                reference: row.reference.clone(),
            },
        )
    })
}

pub(super) fn from_verified(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Result<InnodbWaitReadings> {
    InnodbWaitReadings::from_observations(rows.iter().filter_map(|row| read(source, row)))
}
