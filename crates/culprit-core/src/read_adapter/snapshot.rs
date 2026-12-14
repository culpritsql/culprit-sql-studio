//! The installed union selects source questions and interprets typed final snapshot headers.
use super::invalid_source;
use crate::telemetry::*;
use culprit_model::Result;
use culprit_protocol::NativeReadContext;
use culprit_read::SnapshotDomain;

#[cfg(test)]
mod tests;

pub type SnapshotSource<R, B> = culprit_read::SnapshotSource<BuiltinCaptureFiles, R, B>;
pub type SnapshotRecord = culprit_protocol::SnapshotRecord<TelemetryRecord>;
pub type SnapshotRecheck = culprit_protocol::SnapshotRecheck<NativeSettingsContext>;

impl From<std::convert::Infallible> for NativeSettingsContext {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

impl SnapshotDomain for BuiltinCaptureFiles {
    type Dataset = SnapshotDataset;
    type Question = SourceReadQuestion;
    type Settings = NativeSettingsContext;

    fn snapshot_question(request: &CollectionRequest) -> Result<Option<SourceReadQuestion>> {
        match &request.selection {
            CollectionSelection::Snapshot { input: None, .. } => Ok(None),
            CollectionSelection::SourceRead { focus, .. } => Ok(Some(focus.question)),
            _ => Err(invalid_source()),
        }
    }

    fn declaration(description: &CollectionDescription) -> Option<&PagedSnapshotDescription> {
        description.observation.paged_snapshot()
    }

    fn snapshot_source(record: &TelemetryRecord) -> Option<&str> {
        record.snapshot_source()
    }

    fn changed() -> SourceCompletion {
        SourceCompletion::Changed
    }

    fn finish_page(
        description: CollectionDescription,
        snapshot: StateSnapshotDescription,
        execution: Option<Box<NativeReadContext>>,
        settings: Option<NativeSettingsContext>,
    ) -> Result<SourceCompletion> {
        let header = description.observation.recheck_header(execution, settings).map_err(|_| invalid_source())?;
        description.finish_page(snapshot, header)
    }
}
