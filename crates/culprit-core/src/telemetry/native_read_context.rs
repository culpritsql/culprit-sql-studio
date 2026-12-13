//! Interpret the acquisition header before constructing its portable read context.
use super::{
    CollectionDescription, FocusedSnapshotHeader, PagedCaptureHeader, Result, SnapshotCaptureHeader, SourceObservation,
};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionTarget, NativeReadContext};

impl CollectionDescription {
    /// Native Activity header bounds and source ownership only. The caller authenticates the original capture
    /// and its rows independently; this does not grant native admission or a request generation.
    pub fn activity_read_context(&self) -> Result<NativeReadContext> {
        let native = self
            .observation
            .activity()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if !self.partition_is_consistent() || !native.is_valid() || native.coverage.source != self.source {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let context = NativeReadContext {
            target: self.target.clone(),
            partition: self.partition.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            database_writable: native.database_writable,
        };
        if !context.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(context)
    }

    pub fn snapshot_read_context(&self) -> Result<NativeReadContext> {
        let snapshot = self
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if !self.partition_is_consistent() || !snapshot.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let context = NativeReadContext {
            target: self.target.clone(),
            partition: self.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: match &self.observation {
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
                    scope: None,
                    ..
                } => Some(*database_writable),
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                    scope: None,
                    ..
                } => result.database_writable,
                SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_database_writable(),
                _ => None,
            },
        };
        if !context.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(context)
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
