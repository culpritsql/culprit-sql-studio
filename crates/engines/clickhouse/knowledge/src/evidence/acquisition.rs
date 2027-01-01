use culprit_model::{
    DatabaseLocation, MeasurementScope, Result, error_detail::DeliveryProblem, locate_error, snapshot::SnapshotBase,
};
use culprit_protocol::{CollectionStop, declared_reads::CheckedRows, saved_scan::ObservedFact};

use super::{CapturedWorkload, ClickHouseObservation, ClickhouseFact, SCAN_OBSERVATION_SOURCE};

impl ClickHouseObservation {
    /// The place of a row in a scan, whether the scan asked for it or a capture had it. A row that a check looks at as it
    /// is stands there under its own source. The row of another read is an error and never left out.
    pub fn in_a_scan(self, checked: Option<CheckedRows>) -> Result<ObservedFact<ClickhouseFact>> {
        let fact = ClickhouseFact::Observation(Box::new(self));
        let Some(rows) = checked else {
            return Ok(ObservedFact { source: SCAN_OBSERVATION_SOURCE, scope: MeasurementScope::Server, fact });
        };
        rows.observed(fact).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }
}

/// Settled scan facts from the same session and checked database target.
pub struct ClickHouseAcquisition {
    base: SnapshotBase,
    workload: Option<CapturedWorkload>,
    observations: Vec<ObservedFact<ClickhouseFact>>,
}

impl ClickHouseAcquisition {
    pub fn new(
        base: SnapshotBase,
        workload: Option<CapturedWorkload>,
        observations: Vec<ObservedFact<ClickhouseFact>>,
    ) -> Result<Self> {
        let fields = base.fields();
        let Some(target) = &fields.identity else { return Err(CollectionStop::InvalidPage.error()) };
        let DatabaseLocation::Server { instance: Some(node), .. } = &target.location else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if fields.server.engine != culprit_clickhouse_portable::ID || fields.workload.is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
        for row in &observations {
            let Some(point) = row.fact.observation() else { return Err(CollectionStop::InvalidPage.error()) };
            let key = point.identity();
            // Derived node pressure has no database qualifier. All scan rows that are read have one.
            if key.qualifiers.get("node") != Some(node)
                || (!matches!(point, ClickHouseObservation::NodePressure(_))
                    && key.qualifiers.get("database") != Some(&target.database))
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            if !point.is_valid() {
                return Err(CollectionStop::InvalidPage.error());
            }
        }
        if workload.iter().flat_map(|workload| workload.resources.values()).any(|resources| {
            resources
                .examples
                .iter()
                .any(|sample| &sample.focus.node != node || sample.focus.database != target.database)
        }) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self { base, workload, observations })
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(self) -> (SnapshotBase, Option<CapturedWorkload>, Vec<ObservedFact<ClickhouseFact>>) {
        (self.base, self.workload, self.observations)
    }
}
