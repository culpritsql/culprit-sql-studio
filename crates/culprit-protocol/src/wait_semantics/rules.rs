//! Native names acquire meaning from the source that emitted them. A presentation
//! label is never accepted as a wait, a mechanism or a commit counter.
use crate::reports::commit_pipeline::{CommitPipelineCounterKind, CommitPipelineStage};
use culprit_model::native_counters::{NativeCounterSample, NativeCounterSet};
use culprit_model::waits::{WaitClass, WaitMechanism};

pub struct WaitRules {
    /// Each name that the server gives to the wait of a request for its client to take the rows.
    pub client_output: &'static [&'static str],
    pub mechanism_for: fn(&str) -> Option<WaitMechanism>,
    pub class_for: fn(&str) -> Option<WaitClass>,
    pub commit_stage_for: fn(&str) -> Option<CommitPipelineStage>,
    pub commit_counter_for: fn(&str, &NativeCounterSet, &NativeCounterSample) -> Option<CommitPipelineCounterKind>,
}

impl WaitRules {
    pub const NONE: Self = Self {
        client_output: &[],
        mechanism_for: |_| None,
        class_for: |_| None,
        commit_stage_for: |_| None,
        commit_counter_for: |_, _, _| None,
    };

    pub fn mechanism(&self, native: &str) -> Option<WaitMechanism> {
        if self.client_output.contains(&native) {
            Some(WaitMechanism::ClientResultOutput)
        } else {
            (self.mechanism_for)(native)
        }
    }

    pub fn class(&self, native: &str) -> Option<WaitClass> {
        self.mechanism(native).map(WaitMechanism::class).or_else(|| (self.class_for)(native))
    }

    pub fn commit_stage(&self, native: &str) -> Option<CommitPipelineStage> {
        (self.commit_stage_for)(native)
    }

    pub fn commit_counter(
        &self,
        source: &str,
        set: &NativeCounterSet,
        counter: &NativeCounterSample,
    ) -> Option<CommitPipelineCounterKind> {
        (self.commit_counter_for)(source, set, counter)
    }
}
