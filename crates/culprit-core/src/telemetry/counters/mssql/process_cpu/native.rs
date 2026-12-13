//! Core binds completed CPU samples to the collected snapshot and its original stream.
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_mssql::resources::{
    processor::{Topology, cpu_profile_point_fits},
    processor_capture::ProcessorRead,
};

pub fn cpu_profile_header_is_valid(source: &CollectionDescription) -> bool {
    let Some(snapshot) = source.observation.snapshot() else { return false };
    let read = ProcessorRead::ProcessCpu;
    source.source == read.source()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(read.dataset()))
        && snapshot.is_valid()
        && read.accepts_population(&source.target, &source.partition, &snapshot.sources)
}
pub fn cpu_profile_observation_fits(row: &crate::Observation, source: &CollectionDescription) -> bool {
    if !cpu_profile_header_is_valid(source) || !row.is_valid() {
        return false;
    }
    let Ok(context) = source.snapshot_read_context() else { return false };
    match &row.body {
        crate::ObservationBody::CounterSet(sample) => cpu_profile_point_fits(&row.source, sample, &context),
        crate::ObservationBody::CounterSample(counter) => Topology::accepts_gauge(&row.source, &row.key, counter),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
