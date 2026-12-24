//! Where a read came from, for the rules that ask for nothing else.
use culprit_model::SourceContinuity;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition, source_observation::CollectionSource};

pub struct Origin {
    pub source: &'static str,
    pub context: NativeReadContext,
}

impl CollectionSource for Origin {
    type Observation = ();
    fn observation(&self) -> &() {
        &()
    }
    fn source_name(&self) -> &str {
        self.source
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.context.target, &self.context.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        true
    }
}
