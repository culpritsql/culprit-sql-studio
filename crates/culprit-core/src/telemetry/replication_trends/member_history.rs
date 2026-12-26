//! The counters of a replication group's member, from the authenticated rows of its capture.
use super::CollectionDescription;
use crate::telemetry::{DiagnosticOriginalRow, counter_history::CounterReadings};
use culprit_mysql_knowledge::own_histories::MysqlReadings;

pub(in crate::telemetry) fn member_readings(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<CounterReadings> {
    let original = source.replication_original()?;
    let mut matching =
        rows.iter().filter_map(|row| original.recorded_member(row.record.operational()?)?.reading(row.reference));
    let reading = matching.next()?;
    matching.next().is_none().then(|| CounterReadings::Mysql(MysqlReadings::Member(Box::new(reading))))
}
