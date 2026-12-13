//! Shared immutable native-definition content bindings; row receipts remain the authority.
use super::super::{CollectionDescription, Result, SnapshotDataset};
use crate::telemetry::{
    PagedCaptureHeader, SnapshotCaptureHeader, SourceObservation, SourceReadExecutionScope, SourceReadQuestion,
    TelemetryCollection,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{CollectionStop, SourcePartition};

pub(in crate::telemetry) fn definition_scope(source: &CollectionDescription, domain: &str) -> Result<String> {
    let partition = if let Some(execution) = source.observation.execution_context() {
        if source.observation.collection() != TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)
            || !source.partition_is_consistent()
            || SourceReadExecutionScope::from_context(
                SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
                execution,
            )
            .is_err()
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        &execution.partition
    } else {
        &source.partition
    };
    if source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
        || source.target.database().is_none()
        || !partition.is_qualified()
        || !matches!(partition, SourcePartition::InstanceLocal { .. })
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    source.scoped_id(domain, &())
}

pub(in crate::telemetry) fn definition_dataset(source: &CollectionDescription) -> Option<SnapshotDataset> {
    match &source.observation {
        SourceObservation::Snapshot { snapshot, header: None, scope: None }
        | SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(_)),
            scope: Some(_),
        } => Some(snapshot.dataset),
        SourceObservation::PagedSnapshot { snapshot, header: None, scope: None }
        | SourceObservation::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::SourceRead(_)),
            scope: Some(_),
        } => Some(snapshot.dataset),
        _ => None,
    }
}
