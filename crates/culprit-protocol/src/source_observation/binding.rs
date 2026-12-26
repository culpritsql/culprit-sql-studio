//! Narrow native policies used to authenticate original observations. Decoding the envelope does
//! not require a collector, a driver, or an owner-specific roster.
use crate::{
    ActivitySnapshotDescription, DatasetFields, NativeReadContext, SampleHistoryHeader, SourcePartition,
    StateSnapshotDescription, TelemetryCollection,
};
use culprit_model::{EngineId, Result, SourceState};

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

pub trait SampleScope {
    type Proof<'a>: SampleProof
    where
        Self: 'a;
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<Self::Proof<'_>>;

    /// A matching retained header alone cannot establish the native member that supplied it.
    fn source_history(&self, source: &impl CollectionSource, header: &SampleHistoryHeader) -> Option<Self::Proof<'_>> {
        self.sample_proof(header).filter(|proof| proof.matches_source(source))
    }
}

pub trait SampleProof {
    /// An unidentified historical member can only be distinguished within the original capture.
    fn capture_local(self) -> bool;
    fn matches_source(&self, source: &impl CollectionSource) -> bool;
    fn is_valid(&self) -> bool;
    fn covers_request(self) -> bool;
    fn coverage_state(self) -> Result<SourceState>;
}

pub trait SnapshotProof<D>: Sized {
    type Source;
    type Row;
    fn scope_database_writable(&self) -> Option<bool>;
    /// Investigation scopes may override the snapshot role, including an explicit unknown.
    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>>;

    /// The caller has checked the requested dataset and bounded population.
    /// The owner verifies the native scope against this exact selection.
    fn matches_selection_scope(
        &self,
        source: &Self::Source,
        snapshot: &StateSnapshotDescription<D>,
        subject: &crate::CollectionSubject,
        input: Option<&crate::collection_selection::SnapshotInput<Self::Row, Self>>,
    ) -> bool;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription<D>) -> TelemetryCollection<D>;
    fn scope_focus_key(&self) -> Result<Option<String>>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription<D>) -> bool;
}
/// The installed engines select the native settings namespace, the replication
/// owners and the supported kinds of local data. Protocol authenticates the read.
pub trait AcquisitionPolicy<S>: Sized {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription<DatasetFields<Self>>) -> bool;
    fn accepts_local_read(dataset: DatasetFields<Self>, execution: &NativeReadContext) -> bool;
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

pub trait RequestReceipt<D, Profile> {
    fn focus_key(&self) -> Result<Option<String>>;
    fn accepts_header(&self, snapshot: &StateSnapshotDescription<D>, profile: Option<&Profile>) -> bool;
}
