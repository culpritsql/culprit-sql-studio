//! Bind the protocol's blocking request to the exact authenticated native frame.
use super::{ActivityFrameEvidence, ActivityObservation};

pub type ActivityBlockingFocusResult = culprit_protocol::activity::ActivityBlockingFocusResult<ActivityObservation>;

impl ActivityFrameEvidence<'_> {
    pub fn accepts_focused_blocking(&self, result: &ActivityBlockingFocusResult) -> bool {
        self.source().observation.focused_blocking_result().is_some_and(|(_, stored)| stored == result)
            && result.is_valid_source(self.source(), self.native())
            && result.accepts_observations(self.index(), self.read_complete())
    }

    pub(crate) fn qualified_blocking_point(&self) -> bool {
        self.is_qualified()
            && self
                .source()
                .activity_blocking_result()
                .is_some_and(|result| result.settled() && result.has_visible_point(&self.context(), self.native()))
    }

    /// Completes the selected owner-context question, never a full lock population or SQL-acquisition history.
    pub fn has_complete_owner_context(&self, result: &ActivityBlockingFocusResult) -> bool {
        if !self.read_complete()
            || !self.accepts_focused_blocking(result)
            || !result.settled()
            || result.binding != culprit_model::identity::FocusedRequestBinding::Matched
        {
            return false;
        }
        let edges = self.index().blocking_observations();
        !edges.is_empty() && edges.iter().all(|edge| edge.owner_observed && !edge.reports_waiter_session_id())
    }
}

#[cfg(test)]
pub(super) mod tests;
