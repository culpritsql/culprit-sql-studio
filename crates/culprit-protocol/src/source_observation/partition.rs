//! Structural checks shared by export, replay and live partition admission.
use super::{ReadQuestion, ReadScope, SourceObservation};
use crate::ActivityPopulation;
use crate::{
    ActivityCaptureHeader, CollectionTarget, DatasetFields, NativeDatasetRules, PagedCaptureHeader,
    SampleHistoryHeader, SnapshotCaptureHeader, SourcePartition,
};
use culprit_model::{MeasurementScope, SharedResourceKind};

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    /// Only an unfiltered instance census can establish server-wide session membership.
    pub fn has_qualified_instance_activity(&self, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        let Self::Activity { snapshot: frame, header: None, scope: None } = self else { return false };
        let CollectionTarget::Shared(instance) = target else { return false };
        instance.kind == SharedResourceKind::Instance
            && partition.epoch_for_member(instance).is_some_and(|epoch| frame.epoch.as_deref() == Some(epoch))
            && frame.is_valid()
            && frame.scope == MeasurementScope::Server
            && frame.population == ActivityPopulation::UserSessionsCurrentRequestsAndBlockers
            && frame.database_writable.is_none()
    }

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

impl<D: NativeDatasetRules, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
where
    Fact: ReadScope,
    Fact::Question: ReadQuestion<DatasetFields<D>>,
{
    /// Paged and completed source reads must match the same target, request and
    /// native start time. Only the completed snapshot carries a final timestamp.
    pub fn snapshot_read_partition(&self, target: &CollectionTarget, partition: &SourcePartition) -> Option<bool> {
        let (header, covered) = match self {
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } => {
                (header, self.covers_snapshot_read(snapshot, header))
            }
            Self::PagedSnapshot { snapshot, header: Some(PagedCaptureHeader::SourceRead(header)), .. } => (
                header,
                snapshot.is_valid()
                    && self.matches_execution(header, Some(snapshot.dataset), &snapshot.observed_from, None),
            ),
            _ => return None,
        };
        Some(covered && *partition == SourcePartition::Target && header.execution.target.same_resource(target))
    }
}
