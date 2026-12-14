//! Supply verified plain counter originals. The MySQL owner decides how their measurements combine.
use super::{CollectionDescription, DiagnosticOriginalRow, Result, TelemetryRecord};
use crate::telemetry::StateSnapshotDescription;
use culprit_mysql_knowledge::operational_history::{OperationalChange, OperationalReadings};

mod mysql_digest;

pub(super) fn operational_readings(
    snapshot: &StateSnapshotDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Result<OperationalReadings> {
    let counters = rows.iter().filter_map(|row| {
        let point = row.record.operational()?;
        let source = point.source.as_str();
        Some((source, point.plain_counter_sample(source)?, row.reference))
    });
    OperationalReadings::from_capture(snapshot, counters)
}

impl CollectionDescription {
    pub(super) fn confirms_operational_change(&self, change: OperationalChange<'_>, row: &TelemetryRecord) -> bool {
        let Some((snapshot, row)) = self.observation.snapshot().zip(row.operational()) else { return false };
        let source = row.source.as_str();
        row.plain_counter_sample(source).is_some_and(|set| change.confirms_after(snapshot, source, set))
    }
}
