//! A changed or missing generation takes precedence over a native population result.
use culprit_model::identity::{FocusedRequestBinding as Binding, FocusedRequestMembership as Membership};
use culprit_protocol::request_work::FocusedRequestOutcome;

pub(super) enum Status {
    Missing,
    Changed,
    Unavailable,
    NotObserved,
    Matched,
    Unverified,
    Independent,
}

impl From<FocusedRequestOutcome> for Status {
    fn from(outcome: FocusedRequestOutcome) -> Self {
        match (outcome.binding, outcome.membership) {
            (Binding::ParticipantMissing, _) => Self::Missing,
            (Binding::ParticipantChanged, _) => Self::Changed,
            (_, Membership::Unavailable) => Self::Unavailable,
            (_, Membership::NotObserved) => Self::NotObserved,
            (Binding::Matched, Membership::Observed) => Self::Matched,
            (Binding::UnverifiedOriginalScope, Membership::Observed) => Self::Unverified,
            (Binding::Independent, Membership::Observed) => Self::Independent,
        }
    }
}
