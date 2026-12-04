//! Shared immutable native-definition content bindings; row receipts remain the authority.
use super::super::*;
use crate::telemetry::MssqlQuestion;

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
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        &execution.partition
    } else {
        &source.partition
    };
    if source.target.engine() != crate::engine_ids::MSSQL
        || source.target.database().is_none()
        || !partition.is_qualified()
        || !matches!(partition, SourcePartition::InstanceLocal { .. })
    {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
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

#[derive(Serialize)]
pub(in crate::telemetry) struct PayloadBinding<'a> {
    source_utf16_bytes: Option<&'a str>,
    native_sha256: Option<&'a str>,
    representation: Representation<'a>,
}
#[derive(Serialize)]
enum Representation<'a> {
    Available { sha256: &'a str, redaction_version: u32 },
    Unavailable(PayloadUnavailable),
}
impl<'a> From<&'a MssqlCachedPayload> for PayloadBinding<'a> {
    fn from(value: &'a MssqlCachedPayload) -> Self {
        Self {
            source_utf16_bytes: value.source_utf16_bytes.as_deref(),
            native_sha256: value.native_sha256.as_deref(),
            representation: match &value.payload {
                DefinitionPayload::Available { sha256, redaction_version, .. } => {
                    Representation::Available { sha256, redaction_version: *redaction_version }
                }
                DefinitionPayload::Unavailable { reason } => Representation::Unavailable(*reason),
            },
        }
    }
}
