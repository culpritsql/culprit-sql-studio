//! Selected native Hyperscale topology. Logical labels and parent edges establish no compute/work owner.
use super::*;

pub use culprit_mssql::replication::hyperscale::{
    MSSQL_HYPERSCALE_REPLICAS_SOURCE, MssqlHyperscaleReplica, MssqlReplicationScope,
};

/// Validate the specialized header without reconstructing authority from any body or recursive source lookup.
pub fn mssql_replication_scope(source: &CollectionDescription) -> Result<Option<&MssqlReplicationScope>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlReplicationScope {
                scope,
                database_writable,
            })),
    } = &source.observation
    else {
        return Ok(None);
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if snapshot.dataset != SnapshotDataset::Replication || !snapshot.is_valid() || !scope.is_valid_for(&context) {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    if snapshot.sources.iter().any(|source| {
        matches!(source.source.as_str(), MSSQL_HYPERSCALE_REPLICAS_SOURCE | MSSQL_AZURE_REPLICA_STATE_SOURCE)
            && source.complete_scope
    }) {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(scope))
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;
