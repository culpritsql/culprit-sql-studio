//! Interpret the acquisition header before constructing its portable read context.
use super::{CollectionDescription, PagedCaptureHeader, Result, SnapshotCaptureHeader, SourceObservation};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionTarget, NativeReadContext};

impl CollectionDescription {
    /// Native Activity header bounds and source ownership only. The caller authenticates the original capture
    /// and its rows independently; this does not grant native admission or a request generation.
    pub fn activity_read_context(&self) -> Result<NativeReadContext> {
        culprit_protocol::ActivitySnapshotDescription::read_context(self)
    }

    pub fn snapshot_read_context(&self) -> Result<NativeReadContext> {
        SourceObservation::snapshot_read_context(self)
    }

    pub fn investigation_read_context(&self) -> Result<NativeReadContext> {
        match &self.observation {
            SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::SourceRead(header)),
                scope: Some(_),
                ..
            }
            | SourceObservation::PagedSnapshot {
                header: Some(PagedCaptureHeader::SourceRead(header)),
                scope: Some(_),
                ..
            } => {
                if !self.partition_is_consistent() || !header.execution.is_valid() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                Ok(header.execution.as_ref().clone())
            }
            SourceObservation::Activity { .. } => self.activity_read_context(),
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => {
                let mut context = self.snapshot_read_context()?;
                if let Some(writable) =
                    scope.investigation_database_writable(matches!(self.target, CollectionTarget::Shared(_)))
                {
                    context.database_writable = writable;
                }
                Ok(context)
            }
            _ => self.snapshot_read_context(),
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
