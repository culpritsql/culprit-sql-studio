//! Bind original activity rows to the installed native source and lock checks.
use super::{ActivityBlockingFocusResult, ActivityObservation, CollectionDescription};
use culprit_protocol::{activity::ActivityFrameSource, blocking::own_lock::OwnLock};

pub type ActivityFrameRow<'a> = culprit_protocol::activity::ActivityFrameRow<'a, ActivityObservation>;
pub type ActivityFrameEvidence<'a> =
    culprit_protocol::activity::ActivityFrameEvidence<'a, ActivityObservation, CollectionDescription>;

impl ActivityFrameSource<ActivityObservation> for CollectionDescription {
    type NativeLock = crate::blocking::NativeLockEvidence;

    fn accepts_activity_lock(&self, lock: &Self::NativeLock) -> bool {
        self.lock_read().is_some_and(|read| lock.fits_read(&read))
    }
    fn validate_activity_row(&self, row: &ActivityObservation) -> culprit_model::Result<()> {
        super::SourceObservation::validate_activity_row(self, row)
    }
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult> {
        self.observation.focused_blocking_result().map(|(_, result)| result)
    }
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult> {
        self.activity_blocking_result()
    }
    fn has_qualified_instance_activity(&self) -> bool {
        Self::has_qualified_instance_activity(self)
    }
}

#[cfg(test)]
pub(crate) mod tests;
