use crate::facts::clickhouse::{scan_observation, split_workload};
use culprit_clickhouse_knowledge::evidence::ClickHouseObservation;

pub(super) fn assemble_scan(
    base: culprit_model::snapshot::SnapshotBase,
    workload: Option<culprit_clickhouse_knowledge::evidence::CapturedWorkload>,
    observations: Vec<ClickHouseObservation>,
) -> crate::Result<crate::Snapshot> {
    let (workload, workload_native) = split_workload(workload)?;
    let mut fields = base.into_fields();
    fields.workload = workload;
    let base = culprit_model::snapshot::SnapshotBase::assemble(fields, Default::default())?;
    crate::Snapshot::from_parts(
        base,
        crate::SnapshotNative {
            observations: observations.into_iter().map(scan_observation).collect(),
            workload: workload_native,
            ..crate::SnapshotNative::empty(culprit_clickhouse_portable::ID)
        },
    )
}
