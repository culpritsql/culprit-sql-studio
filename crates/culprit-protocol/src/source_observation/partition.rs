//! Structural checks shared by export, replay and live partition admission.
use super::SourceObservation;
use crate::{ActivityCaptureHeader, PagedCaptureHeader, SampleHistoryHeader, SnapshotCaptureHeader};

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    /// A declaration can carry a native scope only where the corresponding reader
    /// uses it. In particular a scoped record must not hide a file-feed range.
    pub fn has_conflicting_scope(&self) -> bool {
        match self {
            Self::Snapshot { header: Some(header), scope, .. } => match header {
                SnapshotCaptureHeader::SourceRead(_) => scope.is_none(),
                SnapshotCaptureHeader::Acquisition { .. }
                | SnapshotCaptureHeader::FocusedRequest(_)
                | SnapshotCaptureHeader::LocalResource { .. }
                | SnapshotCaptureHeader::FileFeed(_) => scope.is_some(),
            },
            Self::PagedSnapshot { header, scope, .. } => match header {
                Some(PagedCaptureHeader::SourceRead(_)) => scope.is_none(),
                None | Some(PagedCaptureHeader::Acquisition { .. }) => scope.is_some(),
            },
            Self::Activity { header, scope, .. } => match header {
                Some(ActivityCaptureHeader::SourceRead(_)) => scope.is_none(),
                Some(ActivityCaptureHeader::FocusedBlocking { .. }) => false,
                None => scope.is_some(),
            },
            Self::EventHistory { scope, .. } => scope.is_some(),
            Self::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope } => scope.is_none(),
            Self::Snapshot { header: None, .. }
            | Self::SampleHistory { header: SampleHistoryHeader::Retained(_), .. }
            | Self::CollectorConnection(_)
            | Self::DerivedDiagnosis(_)
            | Self::Diagnostics(_)
            | Self::QueryHistory(_) => false,
        }
    }
}
