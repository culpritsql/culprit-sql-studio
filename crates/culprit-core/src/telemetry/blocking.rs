//! Blocking answers retain the exact installed activity row.
use super::ActivityObservation;

pub type ChainMember = culprit_protocol::activity::ChainMember<ActivityObservation>;
pub type ActivityBlockingFocusResult = culprit_protocol::activity::ActivityBlockingFocusResult<ActivityObservation>;

#[cfg(test)]
pub(super) mod tests;
