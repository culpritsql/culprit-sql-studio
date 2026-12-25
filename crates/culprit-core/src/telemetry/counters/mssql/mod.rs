//! Bind the selected processor population to the exact database engine, instance and source.
mod process_cpu;
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_mssql::resources::processor_capture::ProcessorRead;
pub use process_cpu::cpu_profile_header_is_valid;

impl CollectionDescription {
    pub(in crate::telemetry) fn matches_processor_read(&self, read: ProcessorRead) -> bool {
        let SourceObservation::Snapshot { snapshot, header, scope } = &self.observation else {
            return false;
        };
        read.accepts_header(header.is_some() || scope.is_some()) && read.matches_snapshot(self, snapshot)
    }
}

pub fn numa_node_header_is_valid(source: &CollectionDescription) -> bool {
    source.matches_processor_read(ProcessorRead::NumaNodes)
}
