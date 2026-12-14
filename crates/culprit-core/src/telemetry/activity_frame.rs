//! Bind original activity rows to the installed native source and lock checks.
use super::{ActivityBlockingFocusResult, ActivityObservation, CollectionDescription, Result};
use culprit_protocol::activity::ActivityFrameSource;
use culprit_protocol::{ActivitySnapshotDescription, NativeReadContext};

pub type ActivityFrameRow<'a> = culprit_protocol::activity::ActivityFrameRow<'a, ActivityObservation>;
pub type ActivityFrameEvidence<'a> =
    culprit_protocol::activity::ActivityFrameEvidence<'a, ActivityObservation, CollectionDescription>;

impl ActivityFrameSource<ActivityObservation> for CollectionDescription {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        self.observation.activity()
    }
    fn activity_context(&self) -> Result<NativeReadContext> {
        self.activity_read_context()
    }
    fn accepts_activity_row(&self, row: &ActivityObservation) -> bool {
        self.accepts_activity_locks(row) && self.accepts_activity_scope(row)
    }
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult> {
        self.observation.focused_blocking_result().map(|(_, result)| result)
    }
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult> {
        self.activity_blocking_result()
    }
}

#[cfg(test)]
pub(crate) mod tests;
