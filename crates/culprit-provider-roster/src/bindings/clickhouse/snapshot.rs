//! Join ClickHouse's native facts and the resources of its statements to the snapshot of a finished scan.
use culprit_clickhouse_knowledge::evidence::{CapturedWorkload, ClickHouseAcquisition, ClickhouseFact};
use culprit_core::{Observation, ObservationBody, Snapshot, SnapshotAcquisition, SnapshotNative, WorkloadNative};
use culprit_model::{error::Result, snapshot::SnapshotBase};
use culprit_protocol::saved_scan::{MeasuredWorkload, ObservedFact};

pub(crate) fn bind(input: ClickHouseAcquisition) -> Result<SnapshotAcquisition> {
    let (base, workload, observations) = input.into_parts();
    let measured = workload.map(CapturedWorkload::into_positioned).transpose()?;
    let (workload, workload_native) = match measured {
        Some(MeasuredWorkload { workload, costs }) => {
            let native = WorkloadNative::of_costs(&workload, costs)?;
            (Some(workload), native)
        }
        None => (None, WorkloadNative::default()),
    };
    let mut fields = base.into_fields();
    fields.workload = workload;
    let native = SnapshotNative {
        observations: observations.into_iter().map(observed).collect(),
        workload: workload_native,
        ..SnapshotNative::empty(culprit_clickhouse_portable::ID)
    };
    Snapshot::from_parts(SnapshotBase::assemble(fields, Default::default())?, native).map(SnapshotAcquisition::from)
}

fn observed(seen: ObservedFact<ClickhouseFact>) -> Observation {
    Observation::new(seen.source, seen.scope, ObservationBody::Engine(seen.fact.into()))
}

#[cfg(test)]
pub(crate) fn observations(
    scan: &culprit_core::SnapshotDraft,
) -> impl Iterator<Item = &culprit_clickhouse_knowledge::evidence::ClickHouseObservation> {
    use culprit_protocol::own_rows::Lends;
    scan.observations.iter().filter_map(|row| Lends::<ClickhouseFact>::lend(row)?.observation())
}

#[cfg(test)]
mod tests;
