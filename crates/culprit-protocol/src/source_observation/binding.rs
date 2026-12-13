//! Narrow native policies used to authenticate original observations. Decoding the envelope does
//! not require a collector, a driver, or an owner-specific roster.
use crate::{
    ActivitySnapshotDescription, NativeReadContext, SampleHistoryHeader, SourceReadHeader, StateSnapshotDescription,
    TelemetryCollection,
};
use culprit_model::{EngineId, Result, SourceState};

/// The captured question belongs to the engine that supplied the execution receipt.
pub trait ReadScope: Sized {
    type Question;
    fn for_question(question: Self::Question, owner: EngineId) -> Option<Self>;
    fn question_for(&self, owner: EngineId) -> Option<Self::Question>;
}

pub trait ReadQuestion<D> {
    fn accepts_execution(self, dataset: Option<D>, execution: &NativeReadContext) -> bool;
}

pub trait SampleScope {
    type Proof<'a>: SampleProof
    where
        Self: 'a;
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<Self::Proof<'_>>;
}

pub trait SampleProof {
    fn is_valid(self) -> bool;
    fn covers_request(self) -> bool;
    fn coverage_state(self) -> Result<SourceState>;
}

pub trait SnapshotProof<D> {
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription<D>) -> TelemetryCollection<D>;
    fn scope_focus_key(&self) -> Result<Option<String>>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription<D>) -> bool;
}
/// Only a native dataset can establish local measurement and settings decoder rules.
pub trait AcquisitionPolicy<S>: Sized {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription<crate::DatasetFields<Self>>) -> bool;
    fn accepts_acquisition(
        snapshot: &StateSnapshotDescription<crate::DatasetFields<Self>>,
        execution: &NativeReadContext,
        settings: Option<&S>,
    ) -> bool;
}

pub trait ActivityScope<Blocking> {
    fn is_valid_focused_blocking_scope(&self, snapshot: &ActivitySnapshotDescription, result: &Blocking) -> bool;
    fn is_valid_activity_source_read_header(
        &self,
        snapshot: &ActivitySnapshotDescription,
        header: &SourceReadHeader,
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
