//! Bind native NUMA samples to the host's local instance snapshot.
use crate::telemetry::MssqlDataset;
use crate::telemetry::{
    CollectionDescription, CollectionTarget, NativeReadContext, SharedResourceKind, SnapshotDataset, SourceObservation,
    SourcePartition,
};

pub use culprit_mssql::resources::numa_nodes::{
    MSSQL_CPU_NODES_SOURCE, MSSQL_MEMORY_NODES_SOURCE, MSSQL_NUMA_NODES_SOURCE, MssqlNumaNodeKind, MssqlNumaNodePoint,
    numa_node_candidate,
};

pub fn numa_node_header_is_valid(source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &source.observation else {
        return false;
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: header.observed_from.clone(),
        observed_until: header.observed_until.clone(),
        database_writable: None,
    };
    source.source == MSSQL_NUMA_NODES_SOURCE
        && header.dataset == SnapshotDataset::Mssql(MssqlDataset::NumaNodes)
        && header.is_valid()
        && header.sources.len() == 2
        && MssqlNumaNodeKind::ALL
            .into_iter()
            .all(|kind| header.sources.iter().any(|coverage| coverage.source == kind.source()))
        && context.has_qualified_local_owner()
        && matches!((&context.target,&context.partition),(CollectionTarget::Shared(target),SourcePartition::InstanceLocal{member:Some(member),..}) if target==member && target.engine==crate::engine_ids::MSSQL && target.kind==SharedResourceKind::Instance)
}
