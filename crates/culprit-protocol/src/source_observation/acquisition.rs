//! The member that actually executed the read can differ from the stable namespace of its data.
use super::{AcquisitionPolicy, CollectionSource, SnapshotProof, SourceObservation};
use crate::{
    CollectionTarget, DatasetFields, NativeReadContext, PagedCaptureHeader, SnapshotCaptureHeader, SourcePartition,
    StateSnapshotDescription, invalid_page, subject::same_time,
};
use culprit_model::{Result, coverage::UnplacedAnswer};

impl<Dataset, Settings, Activity, Blocking, Scope, Fact: SnapshotProof<Dataset>>
    SourceObservation<Dataset, Settings, crate::request_work::FocusedRequestResult<Activity>, Blocking, Scope, Fact>
{
    /// A guarded read needs the actual executor's role. An activity scope keeps its
    /// original census clock, while a snapshot follow-up retains the execution header.
    /// A page that is described before its rows says nothing about the role. The reader has
    /// `bound` it to the approval on the same connection.
    pub fn investigation_read_context(
        source: &impl crate::activity::ActivityFocusSource<Observation = Self>,
        bound: Option<&NativeReadContext>,
    ) -> Result<NativeReadContext> {
        let observation = source.observation();
        if let Self::Activity { .. } = observation {
            return crate::ActivitySnapshotDescription::read_context(source);
        }
        if let Self::PagedSnapshot { snapshot, header: None, scope: None } = observation {
            let bound = bound.ok_or_else(invalid_page)?;
            if !source.partition_is_consistent() || !snapshot.is_valid() {
                return Err(invalid_page());
            }
            let (target, partition) = source.target_partition();
            return Ok(NativeReadContext {
                target: target.clone(),
                partition: partition.clone(),
                database_writable: bound.database_writable,
                observed_from: snapshot.observed_from.clone(),
                observed_until: bound.observed_until.clone(),
            });
        }
        if observation.engine_scope().is_some()
            && let Some(execution) = observation.execution_context()
        {
            if !source.partition_is_consistent() || !execution.is_valid() {
                return Err(invalid_page());
            }
            return Ok(execution.clone());
        }
        let mut context = Self::snapshot_read_context(source)?;
        if let Self::Snapshot { header: None, scope: Some(scope), .. } = observation
            && let Some(writable) =
                scope.investigation_database_writable(matches!(context.target, CollectionTarget::Shared(_)))
        {
            context.database_writable = writable;
        }
        Ok(context)
    }

    /// Why the capture doesn't fully know its server, as one of its sources says.
    pub fn unplaced(&self) -> Option<&UnplacedAnswer> {
        let of_state = self.snapshot().into_iter().flat_map(|snapshot| &snapshot.sources);
        let of_sessions = self.activity().map(|sessions| &sessions.coverage);
        of_state.chain(of_sessions).find_map(|source| source.unplaced.as_ref())
    }

    /// A snapshot inherits the recorded target and partition. Only a declared native role
    /// can distinguish a writable database from one whose role was not collected.
    pub fn snapshot_read_context(source: &impl CollectionSource<Observation = Self>) -> Result<NativeReadContext> {
        let observation = source.observation();
        let snapshot = observation.snapshot().ok_or_else(invalid_page)?;
        if !source.partition_is_consistent() || !snapshot.is_valid() {
            return Err(invalid_page());
        }
        let database_writable = match observation {
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
                scope: None,
                ..
            } => Some(*database_writable),
            Self::Snapshot { header: Some(SnapshotCaptureHeader::FocusedRequest { result }), scope: None, .. } => {
                result.database_writable
            }
            Self::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_database_writable(),
            _ => None,
        };
        let (target, partition) = source.target_partition();
        let context = snapshot.read_context(target, partition, database_writable);
        if !context.is_valid() {
            return Err(invalid_page());
        }
        Ok(context)
    }
}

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
        if execution.target.database().is_none() || !same_time(from, &execution.observed_from) {
            return None;
        }
        let engine = execution.target.engine();
        let names_its_server = execution.names_its_server(D::servers_have_role(&engine));
        match (self, settings) {
            (Self::StatementCounters | Self::StatementDefinitions | Self::RetainedPlans, None) => {
                names_its_server.then_some(&execution.partition)
            }
            // The tables are those of the whole database, whichever server lists them.
            (dataset, None) if dataset.supports_standalone_catalog() => {
                names_its_server.then_some(&SourcePartition::Target)
            }
            _ if execution.database_writable.is_none() => None,
            (Self::Settings, Some(settings)) => D::settings_partition(execution, settings),
            (Self::Replication, None) if execution.names_its_instance() && D::owns_database_replication(&engine) => {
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

impl<D: AcquisitionPolicy<Settings>, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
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

#[cfg(test)]
mod tests;
