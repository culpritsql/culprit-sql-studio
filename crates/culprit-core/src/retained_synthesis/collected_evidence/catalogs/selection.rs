use super::{CollectionDescription, RetainedAccess, SnapshotCaptureHeader, SourceObservation};
use culprit_evidence::original_projection::catalog::{CatalogPolicy, CatalogScope, CatalogSource, ReadOwner};

pub(crate) fn policy(engine: RetainedAccess<'_>) -> CatalogPolicy {
    let owner = crate::native_spec(engine.owner());
    CatalogPolicy {
        requires_local_owner_without_incarnation: owner.requires_local_catalog_owner_without_incarnation(),
        shares_cluster_catalog: owner.shares_cluster_catalog_across_nodes(),
    }
}

impl CatalogSource for CollectionDescription {
    type NativeDataset = crate::telemetry::NativeDataset;

    fn catalog_scope(&self) -> Option<CatalogScope<'_>> {
        self.partition_is_consistent().then(|| CatalogScope {
            name: &self.source,
            partition: &self.partition,
            owner: read_owner(self),
        })
    }
}

fn read_owner(source: &CollectionDescription) -> Option<ReadOwner<'_>> {
    if let Some(history) = source.query_history() {
        return history.acquisition_owner.as_deref().map(ReadOwner::HistoryAcquisition);
    }
    if source.observation.activity().is_some() {
        return source.activity_read_context().ok().map(ReadOwner::Observation);
    }
    if let Some(context) = source.observation.snapshot_acquisition_context() {
        return Some(ReadOwner::CatalogAcquisition(context));
    }
    if let Some(context) = source.observation.execution_context() {
        return Some(ReadOwner::Observation(context.clone()));
    }
    let context = source.snapshot_read_context().ok()?;
    match source.observation {
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None, ..
        } => Some(ReadOwner::LocalResource(context)),
        _ => Some(ReadOwner::Snapshot(context)),
    }
}
