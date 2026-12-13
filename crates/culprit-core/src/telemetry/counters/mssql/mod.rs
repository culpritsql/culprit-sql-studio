//! Bind the selected processor population to the exact database engine, instance and source.
mod process_cpu;
use crate::telemetry::{CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation};
use culprit_mssql::resources::processor_capture::ProcessorRead;
pub use process_cpu::{cpu_profile_header_is_valid, cpu_profile_observation_fits};

impl CollectionDescription {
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
