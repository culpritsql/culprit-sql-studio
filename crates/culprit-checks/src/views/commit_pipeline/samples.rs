//! Bind concrete observations at the native union only. Counter meaning comes from the admitted owner.
use culprit_model::{native_counters::NativeCounterSet, time::ResetMarker};
use culprit_protocol::reports::commit_pipeline::{CommitPipelineCounter, CommitPipelineOriginal};

pub trait OperationalSample<'a> {
    type Fact;
    fn counters(&self) -> Option<&'a NativeCounterSet>;
    fn file_reset(&self) -> Option<&'a ResetMarker>;
    fn counter_fact(original: CommitPipelineOriginal, values: Vec<CommitPipelineCounter>) -> Self::Fact;
    fn native_fact(&self, original: CommitPipelineOriginal) -> Option<Self::Fact>;
}
