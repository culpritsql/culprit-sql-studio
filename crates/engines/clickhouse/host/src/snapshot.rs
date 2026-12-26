//! Join ClickHouse's native facts and the resources of its statements to the snapshot of a finished scan.
use culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;
use culprit_core::{
    Snapshot, SnapshotAcquisition, SnapshotNative,
    facts::clickhouse::{scan_observation, split_workload},
};
use culprit_model::{error::Result, snapshot::SnapshotBase};

pub(crate) fn bind(input: ClickHouseAcquisition) -> Result<SnapshotAcquisition> {
    let (base, workload, observations) = input.into_parts();
    let (workload, workload_native) = split_workload(workload)?;
    let mut fields = base.into_fields();
    fields.workload = workload;
    let native = SnapshotNative {
        observations: observations.into_iter().map(scan_observation).collect(),
        workload: workload_native,
        ..SnapshotNative::empty(culprit_clickhouse_portable::ID)
    };
    Snapshot::from_parts(SnapshotBase::assemble(fields, Default::default())?, native).map(SnapshotAcquisition::from)
}

#[cfg(test)]
mod tests;
