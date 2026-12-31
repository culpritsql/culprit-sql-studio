//! A read that doesn't show a trouble any more can still lack what would show that it's over. Its incident then stays
//! open and says why. If no read for a long time shows more, nobody waits for the end any more. `culprit-checks`
//! decides how long that is.
use crate::{DiagnosticRecoveryProof, activity::ActivitySnapshotDescription};
use culprit_model::{
    UtcInstant,
    coverage::{MissingRight, SourceState, StateSourceCoverage},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a read says about an incident whose trouble it doesn't show.
pub enum Miss {
    /// The trouble is over.
    Over(DiagnosticRecoveryProof),
    /// It looked for the trouble, and it can't show that it's over.
    Unseen(ReadLacks),
    /// It didn't look for the trouble, or it saw something that can still belong to it.
    Open,
    /// It can't show the trouble, but it shows the request that the trouble belongs to. What earlier reads missed doesn't
    /// count any more.
    RequestGoesOn,
}

impl Miss {
    /// `None` if nothing keeps the read from showing the end, but the trouble can still be there.
    pub fn without_proof(lacks: Option<ReadLacks>) -> Self {
        lacks.map_or(Self::Open, Self::Unseen)
    }
}

/// Why a read can't show whether the trouble is over.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "reason", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ReadLacks {
    /// The poll stopped at its limit after so many sessions, and the server had more.
    Limit { taken: u32 },
    /// The login can't see everything.
    Right { right: MissingRight },
    /// The server doesn't say that it showed everything of this kind.
    Part,
    /// The read has everything, but nothing any more of what the incident is about. Its engine says that this alone
    /// doesn't show that the trouble is over.
    Row,
    /// Only two reads together show the trouble, and these two can't.
    Comparison,
    /// The reads reach another server of the database. None asks the one with the trouble any more, and nothing proves
    /// that the other one took over from it.
    OtherServer,
}

impl ReadLacks {
    /// `None` if the poll had everybody, or if it failed.
    pub fn of_poll(poll: &ActivitySnapshotDescription) -> Option<Self> {
        Some(match (Self::of_source(&poll.coverage)?, poll.cut_off()) {
            (Self::Part, Some((taken, _))) => Self::Limit { taken },
            (lacks, _) => lacks,
        })
    }

    /// `None` if the read has everything of this source, or nothing because it failed. A higher limit doesn't help a
    /// login that can't see everything, so the missing right comes first.
    pub fn of_source(coverage: &StateSourceCoverage) -> Option<Self> {
        if has_failed(coverage) || coverage.fully_observed() {
            return None;
        }
        Some(coverage.missing_right.clone().map_or(Self::Part, |right| Self::Right { right }))
    }

    /// Whether the poll shows everybody whose trouble can open an incident. One that was only cut does, because those who
    /// wait and those who have been at work for long come first in every list.
    pub fn shows_all_troubles(poll: &ActivitySnapshotDescription) -> bool {
        !has_failed(&poll.coverage) && matches!(Self::of_poll(poll), None | Some(Self::Limit { .. }))
    }

    /// The same for a source of a report. Its rows aren't about sessions, so nothing says which of them come first.
    pub fn shows_all_of(coverage: &StateSourceCoverage) -> bool {
        !has_failed(coverage) && Self::of_source(coverage).is_none()
    }

    /// The reason after `before`. That the next poll took one session more or less is no news.
    fn after(self, before: Self) -> Self {
        match (before, self) {
            (before @ Self::Limit { .. }, Self::Limit { .. }) => before,
            (_, now) => now,
        }
    }
}

fn has_failed(coverage: &StateSourceCoverage) -> bool {
    matches!(coverage.state, SourceState::Unavailable | SourceState::NotApplicable)
}

/// Since when no read has shown the trouble, although none could show that it's over. The times are the server's.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct UnseenEnd {
    /// The first read that missed it.
    pub since: UtcInstant,
    /// The read with which that had lasted for so long that nobody waits for the end any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub until: Option<UtcInstant>,
    /// What the last read lacked.
    pub why: ReadLacks,
}

impl UnseenEnd {
    /// After one more read that looked for the trouble in vain. Only such a read can be the last one, so a time in
    /// which nobody looked never ends an incident by itself.
    pub(super) fn next(
        before: Option<Self>,
        why: ReadLacks,
        at: &UtcInstant,
        is_long: impl Fn(&UtcInstant, &UtcInstant) -> bool,
    ) -> Self {
        let Some(Self { since, until, why: known }) = before else {
            return Self { since: at.clone(), until: None, why };
        };
        let until = until.or_else(|| is_long(&since, at).then(|| at.clone()));
        Self { since, until, why: why.after(known) }
    }

    /// Nobody has read the server with the trouble since then.
    pub(crate) fn of_other_server(since: UtcInstant, until: UtcInstant) -> Self {
        Self { since, until: Some(until), why: ReadLacks::OtherServer }
    }

    /// Since when nobody has read the server with the trouble. `None` if anything else hides the end.
    pub fn server_unread_since(&self) -> Option<&UtcInstant> {
        (self.why == ReadLacks::OtherServer).then_some(&self.since)
    }

    /// No single read says that nobody reads a server any more, so an incident only ends with that.
    pub(super) fn is_valid(&self) -> bool {
        match &self.until {
            Some(until) => self.since < *until,
            None => self.why != ReadLacks::OtherServer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadLacks, UnseenEnd};
    use crate::{CollectionStop, activity::tests::description, source_read::tests::at};
    use culprit_model::{ErrorCode, StateSourceCoverage, coverage::SourceFailure};

    #[test]
    fn a_poll_with_everybody_has_no_reason_and_a_missing_right_comes_before_the_limit() {
        assert_eq!(ReadLacks::of_poll(&description(500, true)), None);
        assert_eq!(ReadLacks::of_poll(&description(500, false)), Some(ReadLacks::Part));
        let mut poll = description(500, false);
        (poll.native_rows, poll.coverage.stopped) = (700, Some(CollectionStop::RowLimit));
        assert_eq!(ReadLacks::of_poll(&poll), Some(ReadLacks::Limit { taken: 500 }));
        // The server counted its sessions. That a poll can end some incidents says nothing about the others.
        poll.counted.waiting = Some(5);
        assert_eq!(ReadLacks::of_poll(&poll), Some(ReadLacks::Limit { taken: 500 }));
        poll.coverage = poll.coverage.with_failure(Some(SourceFailure::missing(&["PROCESS"])));
        let Some(ReadLacks::Right { right }) = ReadLacks::of_poll(&poll) else { panic!("a higher limit doesn't help") };
        assert_eq!(right.names().unwrap().render_text(), "PROCESS");
    }

    /// On a server with more sessions than a poll takes, every poll is cut. If that counted as no answer, two targets would
    /// open every incident of such a server twice.
    #[test]
    fn a_poll_that_was_only_cut_shows_all_troubles_and_no_other_one_with_a_gap_does() {
        assert!(ReadLacks::shows_all_troubles(&description(500, true)));
        let mut poll = description(500, false);
        assert!(!ReadLacks::shows_all_troubles(&poll) && !ReadLacks::shows_all_of(&poll.coverage));
        (poll.native_rows, poll.coverage.stopped) = (700, Some(CollectionStop::RowLimit));
        assert!(ReadLacks::shows_all_troubles(&poll) && !ReadLacks::shows_all_of(&poll.coverage));
        poll.coverage = poll.coverage.with_failure(Some(SourceFailure::missing(&["PROCESS"])));
        assert!(!ReadLacks::shows_all_troubles(&poll));
        poll.coverage = StateSourceCoverage::unavailable("waits".into(), ErrorCode::QueryFailed, None);
        assert!(!ReadLacks::shows_all_troubles(&poll) && !ReadLacks::shows_all_of(&poll.coverage));
    }

    #[test]
    fn a_read_that_failed_or_was_refused_did_not_look() {
        let refused = [SourceFailure::missing(&["PROCESS"]), ErrorCode::QueryFailed.into()];
        for failure in refused {
            let failed = StateSourceCoverage::unavailable("waits".into(), failure, None);
            assert_eq!(ReadLacks::of_source(&failed), None, "{failed:?}");
        }
    }

    #[test]
    fn the_first_miss_stays_and_only_a_read_that_looked_long_after_it_is_the_last_one() {
        let next = |before, why, minute| {
            UnseenEnd::next(before, why, &at(minute), |since, now| (since, now) >= (&at(1), &at(5)))
        };
        let first = next(None, ReadLacks::Limit { taken: 500 }, 1);
        assert_eq!(first, UnseenEnd { since: at(1), until: None, why: ReadLacks::Limit { taken: 500 } });
        assert_eq!(next(Some(first.clone()), ReadLacks::Limit { taken: 498 }, 2), first, "nothing new is written");
        let last = next(Some(first.clone()), ReadLacks::Part, 6);
        assert_eq!(last, UnseenEnd { since: at(1), until: Some(at(6)), why: ReadLacks::Part });
        assert!(first.is_valid() && last.is_valid());
        assert_eq!(next(Some(last), ReadLacks::Part, 7).until, Some(at(6)));
        assert!(!UnseenEnd { until: Some(at(1)), ..first }.is_valid());
    }
}
