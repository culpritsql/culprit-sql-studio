use crate::facts::clickhouse::{scan_observation, split_workload};
use culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;
use culprit_model::snapshot::SnapshotBase;

impl TryFrom<ClickHouseAcquisition> for crate::Snapshot {
    type Error = culprit_model::error::Error;

    fn try_from(input: ClickHouseAcquisition) -> culprit_model::error::Result<Self> {
        let (base, workload, observations) = input.into_parts();
        let (workload, workload_native) = split_workload(workload)?;
        let mut fields = base.into_fields();
        fields.workload = workload;
        let base = SnapshotBase::assemble(fields, Default::default())?;
        Self::from_parts(
            base,
            crate::SnapshotNative {
                observations: observations.into_iter().map(scan_observation).collect(),
                workload: workload_native,
                ..crate::SnapshotNative::empty(culprit_clickhouse_portable::ID)
            },
        )
    }
}
