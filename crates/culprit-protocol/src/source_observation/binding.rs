//! Narrow native policies used to authenticate original observations. Decoding the envelope does
//! not require a collector, a driver, or an owner-specific roster.
use crate::{
    ActivitySnapshotDescription, DatasetFields, NativeReadContext, SampleHistoryHeader, SourcePartition,
    StateSnapshotDescription, TelemetryCollection,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    collection_selection::Selected,
    request_work::FocusedRequestResult,
};
use culprit_model::{EngineId, Result, SourceState};
use serde::Serialize;

/// A request and its response share a named source, subject and native partition.
pub trait CollectionSource {
    type Observation;
    fn observation(&self) -> &Self::Observation;
    fn source_name(&self) -> &str;
    fn continuity(&self) -> &culprit_model::SourceContinuity;
    fn target_partition(&self) -> (&crate::CollectionTarget, &SourcePartition);
    fn partition_is_consistent(&self) -> bool;
}

/// The captured question belongs to the engine that supplied the execution receipt.
pub trait ReadScope: Sized {
    type Question;
    fn for_question(question: Self::Question, owner: EngineId) -> Option<Self>;
    fn question_for(&self, owner: EngineId) -> Option<Self::Question>;
}

/// The history that a read of earlier samples recorded about itself.
pub trait SampleScope {
    /// `None` if the scope is no history, or if this header isn't the one that it recorded.
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<&dyn SampleProof>;

    /// A matching retained header alone cannot establish the native member that supplied it.
    fn source_history(&self, source: &impl CollectionSource, header: &SampleHistoryHeader) -> Option<&dyn SampleProof> {
        let (target, partition) = source.target_partition();
        self.sample_proof(header)
            .filter(|proof| proof.matches_source(target, partition, source.continuity(), source.source_name()))
    }
}

pub trait SampleProof {
    /// An unidentified historical member can only be distinguished within the original capture.
    fn capture_local(&self) -> bool;
    fn matches_source(
        &self,
        target: &crate::CollectionTarget,
        partition: &SourcePartition,
        continuity: &culprit_model::SourceContinuity,
        source: &str,
    ) -> bool;
    fn is_valid(&self) -> bool;
    fn covers_request(&self) -> bool;
    fn coverage_state(&self) -> Result<SourceState>;
}

/// What a read recorded about itself, answered from its scope and its header alone.
pub trait SnapshotProof<D> {
    fn scope_database_writable(&self) -> Option<bool>;
    /// Investigation scopes may override the snapshot role, including an explicit unknown.
    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>>;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription<D>) -> TelemetryCollection<D>;
    fn scope_focus_key(&self) -> Result<Option<String>>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription<D>) -> bool;
}

/// Whether a scope belongs to the capture that carries it, and answers the request that asked for it.
pub trait ScopeProof<D, Source, Request>: Sized {
    /// Whether the place that the scope recorded is this capture's. The capture asks it while it is validated, so an
    /// answer must not validate the whole capture again.
    fn scope_partition_is_consistent(&self, source: &Source, snapshot: &StateSnapshotDescription<D>) -> bool;
    /// The caller has checked the requested dataset and bounded population.
    /// The owner verifies the native scope against this exact selection.
    fn matches_selection_scope(
        &self,
        source: &Source,
        snapshot: &StateSnapshotDescription<D>,
        subject: &crate::CollectionSubject,
        selected: Selected<'_, Request, Self>,
    ) -> bool;
    /// Whose request the read followed. `None` if the scope isn't about one request.
    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<Request>>;
    /// Mutable access to the request focus recorded by this scope, if it holds one.
    fn scope_activity_focus_mut(&mut self) -> Option<&mut ActivityRequestFocus<Request>> {
        None
    }
}
/// The installed engines select the native settings namespace, the replication
/// owners and the supported kinds of local data. Protocol authenticates the read.
pub trait AcquisitionPolicy<S>: Sized {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription<DatasetFields<Self>>) -> bool;
    fn accepts_local_read(dataset: DatasetFields<Self>, execution: &NativeReadContext) -> bool;
    /// Whether an engine's own dataset is a list of the whole database, which needs no question and no scope.
    fn lists_a_database(&self) -> bool;
    fn owns_database_replication(engine: &EngineId) -> bool;
    /// Whether a server that counts statements can hold a copy of the database that nobody may write to.
    fn servers_have_role(engine: &EngineId) -> bool;
    fn settings_partition<'a>(execution: &'a NativeReadContext, settings: &S) -> Option<&'a SourcePartition>;
}

pub trait ActivityScope<Blocking> {
    type Row;
    fn accepts_activity_row(&self, row: &Self::Row) -> bool;
    fn is_valid_focused_blocking_scope(&self, snapshot: &ActivitySnapshotDescription, result: &Blocking) -> bool;
    fn is_valid_activity_source_read_header(&self, snapshot: &ActivitySnapshotDescription) -> bool;
    fn accepts_activity_source(
        &self,
        source: &impl crate::activity::ActivityFocusSource,
        snapshot: &ActivitySnapshotDescription,
    ) -> bool;
}

pub trait BlockingReceipt {
    fn focus_key(&self) -> Result<String>;
    fn accepts_header(&self, snapshot: &ActivitySnapshotDescription) -> bool;
}

pub trait RequestReceipt<D> {
    fn focus_key(&self) -> Result<Option<String>>;
    fn accepts_header(&self, snapshot: &StateSnapshotDescription<D>) -> bool;
}

/// Which requests the installed engines can follow while they run.
pub trait FollowedRequests<Row> {
    fn follows(request: &ActivityRequestFocus<Row>) -> bool;
}

impl<D, N, L> RequestReceipt<DatasetFields<D>> for FocusedRequestResult<RequestPoint<N, L>>
where
    D: FollowedRequests<RequestPoint<N, L>>,
    N: RequestSession,
    L: ActivityLock,
    ActivityRequestFocus<RequestPoint<N, L>>: Serialize,
{
    fn focus_key(&self) -> Result<Option<String>> {
        self.focus.as_deref().map(ActivityRequestFocus::key).transpose()
    }

    fn accepts_header(&self, snapshot: &StateSnapshotDescription<DatasetFields<D>>) -> bool {
        self.is_valid_header(snapshot)
            && (!matches!(snapshot.dataset, DatasetFields::CurrentRequestWork)
                || self.focus.as_deref().is_none_or(D::follows))
    }
}
