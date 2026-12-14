//! Supply verified plain counter originals. The MySQL owner decides how their measurements combine.
use super::{
    AdjacentCounters, CollectionDescription, CounterIncidentFrame, DiagnosticOriginalRow, DiagnosticScope, Result,
    TelemetryRecord,
};
use crate::telemetry::StateSnapshotDescription;
use culprit_model::ObservationBounds;
use culprit_mysql_knowledge::operational_history::{OperationalChange, OperationalReadings};
use std::sync::Arc;

mod mysql_digest;

impl CounterIncidentFrame {
    pub(super) fn from_operational_capture(
        scope: &Arc<DiagnosticScope>,
        bounds: ObservationBounds,
        snapshot: &StateSnapshotDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        let counters = rows.iter().filter_map(|row| {
            let point = row.record.operational()?;
            let source = point.source.as_str();
            Some((source, point.plain_counter_sample(source)?, row.reference))
        });
        let readings = OperationalReadings::from_capture(snapshot, counters)?;
        Ok(Self::MysqlOperational(AdjacentCounters::new(scope, bounds, readings)))
    }
}

impl CollectionDescription {
    pub(super) fn confirms_operational_change(&self, change: OperationalChange<'_>, row: &TelemetryRecord) -> bool {
        let Some((snapshot, row)) = self.observation.snapshot().zip(row.operational()) else { return false };
        let source = row.source.as_str();
        row.plain_counter_sample(source).is_some_and(|set| change.confirms_after(snapshot, source, set))
    }
}
