use culprit_model::{DatabaseLocation, Result, snapshot::SnapshotBase};
use culprit_protocol::CollectionStop;

use super::{CapturedWorkload, ClickHouseObservation};

/// Settled scan facts from the same session and checked database target.
pub struct ClickHouseAcquisition {
    base: SnapshotBase,
    workload: Option<CapturedWorkload>,
    observations: Vec<ClickHouseObservation>,
}

impl ClickHouseAcquisition {
    pub fn new(
        base: SnapshotBase,
        workload: Option<CapturedWorkload>,
        observations: Vec<ClickHouseObservation>,
    ) -> Result<Self> {
        let fields = base.fields();
        let Some(target) = &fields.identity else { return Err(CollectionStop::InvalidPage.error()) };
        let DatabaseLocation::Server { instance: Some(node), .. } = &target.location else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if fields.server.engine != culprit_clickhouse_portable::ID || fields.workload.is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
        for point in &observations {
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

    pub fn into_parts(self) -> (SnapshotBase, Option<CapturedWorkload>, Vec<ClickHouseObservation>) {
        (self.base, self.workload, self.observations)
    }
}
