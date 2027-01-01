//! Structural checks shared by export, replay and live partition admission.
use super::{ReadScope, SourceObservation};
use crate::ActivityPopulation;
use crate::activity::RequestPoint;
use crate::diagnostic_scope::{DiagnosticScope, DiagnosticSource};
use crate::source_read::ReadQuestion;
use crate::{
    ActivityCaptureHeader, CollectionTarget, DatasetFields, NativeDatasetRules, PagedCaptureHeader,
    SampleHistoryHeader, SnapshotCaptureHeader, SourcePartition,
};
use culprit_model::{ActivityScopeBasis, MeasurementScope, SharedResourceKind, StateSourceCoverage};

impl<Dataset, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    /// Only an unfiltered instance census can establish server-wide session membership.
    pub fn has_qualified_instance_activity(&self, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        let Self::Activity { snapshot: frame, header: None, scope: None } = self else { return false };
        frame.population == ActivityPopulation::UserSessionsCurrentRequestsAndBlockers
            && self.is_activity_of_a_server(target, partition)
    }

    /// Whether these rows are of one server that names itself and its current run. A question about one of its requests
    /// brings such rows too, but not everybody.
    pub fn is_activity_of_a_server(&self, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        let Self::Activity { snapshot: frame, .. } = self else { return false };
        let CollectionTarget::Shared(instance) = target else { return false };
        instance.kind == SharedResourceKind::Instance
            && partition.epoch_for_member(instance).is_some_and(|epoch| frame.epoch.as_deref() == Some(epoch))
            && frame.is_valid()
            && frame.scope == MeasurementScope::Server
            && frame.database_writable.is_none()
    }

    /// Whether a row can be among these: one of the server if they are of a server, otherwise one of the target.
    pub(super) fn holds_row_of<Session, Lock>(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        row: &RequestPoint<Session, Lock>,
    ) -> bool {
        let of_a_server = row.scope == ActivityScopeBasis::InstanceMember;
        let Self::Activity { snapshot: frame, .. } = self else { return false };
        if of_a_server || frame.scope == MeasurementScope::Server {
            return of_a_server && self.is_activity_of_a_server(target, partition);
        }
        target.database().is_none_or(|database| row.database_context_is_consistent(&database.database))
    }

    /// A declaration can carry a native scope only where the corresponding reader
    /// uses it. In particular a scoped record must not hide a file-feed range.
    pub fn has_conflicting_scope(&self) -> bool {
        match self {
            Self::Snapshot { header: Some(header), scope, .. } => match header {
                SnapshotCaptureHeader::SourceRead(_) => scope.is_none(),
                SnapshotCaptureHeader::Acquisition { .. }
                | SnapshotCaptureHeader::FocusedRequest { .. }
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

impl<D: NativeDatasetRules, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
where
    Fact: ReadScope,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
{
    /// Paged and completed source reads must match the same target, request and
    /// native start time. Only the completed snapshot carries a final timestamp.
    pub fn snapshot_read_partition(source: &impl super::CollectionSource<Observation = Self>) -> Option<bool> {
        let observation = source.observation();
        let (target, partition) = source.target_partition();
        let (header, covered) = match observation {
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } => {
                (header, observation.covers_snapshot_read(snapshot, header))
            }
            Self::PagedSnapshot { snapshot, header: Some(PagedCaptureHeader::SourceRead(header)), .. } => (
                header,
                snapshot.is_valid()
                    && observation.matches_execution(
                        header,
                        Some(snapshot.dataset),
                        snapshot.sources.iter().map(String::as_str),
                        &snapshot.observed_from,
                        None,
                    ),
            ),
            _ => return None,
        };
        Some(
            covered
                && *partition == SourcePartition::Target
                && header.execution.target.same_resource(target)
                && observation.matches_read_source(source),
        )
    }

    pub(super) fn matches_read_source(&self, source: &impl super::CollectionSource) -> bool {
        self.source_read_question()
            .is_some_and(|question| question.policy().source.accepts(std::iter::once(source.source_name())))
    }
}

impl<Dataset, Settings, Request, Blocking, Source: DiagnosticSource, Fact>
    SourceObservation<Dataset, Settings, Request, Blocking, DiagnosticScope<Source>, Fact>
{
    /// Apply the common namespace rules after the target, partition shape and native
    /// bindings have been checked. An unidentified member cannot establish continuity.
    pub fn matches_source_namespace(
        &self,
        source: &str,
        target: &CollectionTarget,
        partition: &SourcePartition,
    ) -> bool {
        // One copy that names itself is known also if it hides its start, as long as the source says so.
        let is_known = |source: &StateSourceCoverage| partition.can_be_followed(source.hidden_start.as_deref());
        match self {
            // Local synthesis reuses the original partition, including explicit uncertainty.
            Self::DerivedDiagnosis(description) => {
                source == crate::derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE && description.is_valid()
            }
            Self::Diagnostics(description) => {
                partition.is_qualified()
                    && description.is_valid()
                    && description.scope_bindings.values().all(|scope| scope.target.same_resource(target))
            }
            Self::QueryHistory(history) => {
                partition.is_qualified()
                    && history.acquisition_owner.as_ref().is_none_or(|owner| {
                        *partition == SourcePartition::Target && owner.target == *target && history.is_valid()
                    })
            }
            Self::Activity { snapshot, header: None, scope: None } => {
                if let SourcePartition::InstanceLocal { epoch, .. } = partition
                    && epoch != &snapshot.epoch
                {
                    return false;
                }
                is_known(&snapshot.coverage) || (!snapshot.coverage.complete_scope && snapshot.is_valid())
            }
            Self::Snapshot { snapshot, header: None, scope: None } => {
                partition.is_qualified()
                    || snapshot.is_valid()
                        && snapshot.sources.iter().all(|source| !source.complete_scope || is_known(source))
            }
            // Each event says itself when it happened. So the member that had it is enough.
            Self::EventHistory { scope: None, .. } => partition.places_events(),
            // The provisional page supplies the names. Its final snapshot supplies the coverage.
            Self::PagedSnapshot { snapshot, header: None, scope: None } => {
                partition.is_qualified() || snapshot.is_valid()
            }
            _ => partition.is_qualified(),
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
