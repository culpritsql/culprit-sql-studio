//! Bind the selected processor population to the exact database engine, instance and source.
mod process_cpu;
use crate::telemetry::{CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation};
use culprit_mssql::resources::{processor_capture::ProcessorRead, sample::ResourceSample};
pub use process_cpu::cpu_profile_header_is_valid;

impl CollectionDescription {
    pub fn accepts_processor_row(&self, read: ProcessorRead, row: &crate::Observation) -> bool {
        self.matches_processor_read(read)
            && row.cpu_profile_row().is_ok_and(|sample| read.accepts_row(&sample, || self.snapshot_read_context()))
    }

    pub(in crate::telemetry) fn matches_processor_read(&self, read: ProcessorRead) -> bool {
        let SourceObservation::Snapshot { snapshot, header, scope } = &self.observation else {
            return false;
        };
        self.source == read.source()
            && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(read.dataset()))
            && snapshot.is_valid()
            && read.accepts_header(header.is_some() || scope.is_some())
            && read.accepts_population(&self.target, &self.partition, &snapshot.sources)
    }
}

pub fn numa_node_header_is_valid(source: &CollectionDescription) -> bool {
    source.matches_processor_read(ProcessorRead::NumaNodes)
}
