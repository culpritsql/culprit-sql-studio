//! Bind the two authenticated gauges from a single operational read.
use super::{
    CollectionDescription, CollectionStop, DiagnosticOriginalRow, INNODB_HISTORY_LENGTH, INNODB_METRICS,
    INNODB_PURGE_LIMIT, InnodbPurgeBacklog, InnodbPurgeReading, Result, TelemetryRecord, innodb_metric::InnodbMetric,
};

fn from_row(source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> Option<InnodbPurgeReading> {
    let metric = InnodbMetric::from_record(source, row.record)?;
    if metric.set.identity.id != INNODB_HISTORY_LENGTH || metric.set.properties.get("native_type")? != "value" {
        return None;
    }
    let reading = InnodbPurgeReading {
        member: metric.member.into(),
        enabled_at: metric.enabled_at.into(),
        observed_at: metric.observed_at.into(),
        limit: metric.gauge("global_variables", INNODB_PURGE_LIMIT)?.into(),
        history_length: metric.gauge(INNODB_METRICS, INNODB_HISTORY_LENGTH)?.into(),
        reference: row.reference.clone(),
    };
    reading.is_valid().then_some(reading)
}

pub(super) fn in_capture(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Result<Option<InnodbPurgeReading>> {
    let mut readings = rows.iter().filter_map(|row| from_row(source, row));
    let reading = readings.next();
    if readings.next().is_some() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(reading)
}

pub(super) fn matches_after(
    interval: &InnodbPurgeBacklog,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> bool {
    let row = DiagnosticOriginalRow { reference: &interval.after.reference, record };
    interval.exceeded_limit() && from_row(source, &row).as_ref() == Some(&interval.after)
}
