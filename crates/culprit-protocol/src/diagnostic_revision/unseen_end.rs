//! A poll that doesn't show a trouble any more can still lack the session that has it. Its incident then stays open and
//! says why.
use crate::activity::ActivitySnapshotDescription;
use culprit_model::coverage::MissingRight;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Why the last poll can't show whether the trouble is over.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "reason", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum UnseenEnd {
    /// It stopped at its limit after so many sessions, and the server had more.
    Limit { taken: u32 },
    /// The login can't see every session.
    Right { right: MissingRight },
    /// The server doesn't say that it showed every session and what each one does.
    Part,
}

impl UnseenEnd {
    /// `None` if the poll had everybody. A higher limit doesn't help a login that can't see every session, so the
    /// missing right comes first.
    pub fn of(poll: &ActivitySnapshotDescription) -> Option<Self> {
        if poll.coverage.fully_observed() {
            return None;
        }
        Some(match (&poll.coverage.missing_right, poll.cut_off()) {
            (Some(right), _) => Self::Right { right: right.clone() },
            (None, Some((taken, _))) => Self::Limit { taken },
            (None, None) => Self::Part,
        })
    }

    /// The reason after `before`. That the next poll took one session more or less is no news.
    pub(super) fn after(self, before: Option<Self>) -> Self {
        match (before, self) {
            (Some(before @ Self::Limit { .. }), Self::Limit { .. }) => before,
            (_, now) => now,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UnseenEnd;
    use crate::{CollectionStop, activity::tests::description};
    use culprit_model::coverage::SourceFailure;

    #[test]
    fn a_poll_with_everybody_has_no_reason_and_a_missing_right_comes_before_the_limit() {
        assert_eq!(UnseenEnd::of(&description(500, true)), None);
        assert_eq!(UnseenEnd::of(&description(500, false)), Some(UnseenEnd::Part));
        let mut poll = description(500, false);
        (poll.native_rows, poll.coverage.stopped) = (700, Some(CollectionStop::RowLimit));
        assert_eq!(UnseenEnd::of(&poll), Some(UnseenEnd::Limit { taken: 500 }));
        // The server counted its sessions. That a poll can end some incidents says nothing about the others.
        poll.counted.waiting = Some(5);
        assert_eq!(UnseenEnd::of(&poll), Some(UnseenEnd::Limit { taken: 500 }));
        poll.coverage = poll.coverage.with_failure(Some(SourceFailure::missing(&["PROCESS"])));
        let Some(UnseenEnd::Right { right }) = UnseenEnd::of(&poll) else { panic!("a higher limit doesn't help") };
        assert_eq!(right.names().unwrap().render(), "PROCESS");
    }
}
