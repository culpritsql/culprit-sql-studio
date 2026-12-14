//! The member that actually executed the read can differ from the stable namespace of its data.
use super::{AcquisitionPolicy, SourceObservation};
use crate::{
    CollectionTarget, DatasetFields, NativeReadContext, PagedCaptureHeader, SnapshotCaptureHeader, SourcePartition,
    StateSnapshotDescription, subject::same_time,
};
use culprit_model::SharedResourceKind;

impl<D> DatasetFields<D> {
    fn acquisition_namespace<'a, Settings>(
        &self,
        from: &str,
        execution: &'a NativeReadContext,
        settings: Option<&Settings>,
    ) -> Option<&'a SourcePartition>
    where
        D: AcquisitionPolicy<Settings>,
    {
        if !execution.has_qualified_local_owner()
            || execution.target.database().is_none()
            || execution.database_writable.is_none()
            || !matches!(&execution.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                if member.kind == SharedResourceKind::Instance)
            || !same_time(from, &execution.observed_from)
        {
            return None;
        }
        match (self, settings) {
            (Self::Settings, Some(settings)) => D::settings_partition(execution, settings),
            (Self::StatementCounters | Self::StatementDefinitions, None) => Some(&execution.partition),
            (Self::Replication, None) if D::owns_database_replication(&execution.target.engine()) => {
                Some(&execution.partition)
            }
            _ => None,
        }
    }
}

impl<D> StateSnapshotDescription<DatasetFields<D>> {
    pub(super) fn acquisition_namespace<'a, Settings>(
        &self,
        execution: &'a NativeReadContext,
        settings: Option<&Settings>,
    ) -> Option<&'a SourcePartition>
    where
        D: AcquisitionPolicy<Settings>,
    {
        if !self.is_valid() || !same_time(&self.observed_until, &execution.observed_until) {
            return None;
        }
        self.dataset.acquisition_namespace(&self.observed_from, execution, settings)
    }
}

impl<D: AcquisitionPolicy<Settings>, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
{
    /// Both paged and completed headers bind the exact target and the same data partition.
    pub fn matches_acquisition_partition(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
    ) -> Option<bool> {
        let (execution, namespace) = match self {
            Self::PagedSnapshot {
                snapshot,
                header: Some(PagedCaptureHeader::Acquisition { execution, settings_context }),
                scope: None,
            } => {
                if !snapshot.is_valid() {
                    return Some(false);
                }
                (
                    execution,
                    snapshot.dataset.acquisition_namespace(
                        &snapshot.observed_from,
                        execution,
                        settings_context.as_ref(),
                    ),
                )
            }
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
                scope: None,
            } => (execution, snapshot.acquisition_namespace(execution, settings_context.as_ref())),
            _ => return None,
        };
        Some(execution.target == *target && namespace == Some(partition))
    }
}
