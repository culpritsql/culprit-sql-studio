//! Bind native NUMA samples to the host's local instance snapshot.

use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation};
use culprit_mssql::resources::processor_capture::ProcessorRead;

pub fn numa_node_header_is_valid(source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &source.observation else {
        return false;
    };
    let read = ProcessorRead::NumaNodes;
    source.source == read.source()
        && header.dataset == SnapshotDataset::Native(NativeDataset::Mssql(read.dataset()))
        && header.is_valid()
        && read.accepts_population(&source.target, &source.partition, &header.sources)
}
