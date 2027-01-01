//! What a statement that ran out of time costs an answer of several sources: only the source that it was for.
//!
//! This holds only if the session goes on. Without it nobody can ask any more whether all of the answer comes from one
//! server, and then nothing of it counts. This rule is the same on every engine. Only the engine knows how its server ends
//! a statement.
use crate::{CollectionStop, activity::MissingReason};
use culprit_model::{Result, SourceFailure, StateSourceCoverage};
use std::time::Duration;

/// How long a session waits for a statement that the server itself ends at this limit. It gets a tenth more for its answer.
/// Stopping the statement instead costs the session, and with it everything that the read has and still wants to ask.
pub fn until_the_server_ends_it(limit: Duration) -> Duration {
    limit + limit / 10
}

/// So many sources of one read may run out of time. The read has time for that and for the question at its end whether all of
/// the answer comes from one server. With more of them it could run out of time itself, and then nothing of it would count.
pub const MOST_LATE: usize = 2;

/// Whether this is provably still the session that it was. One that doesn't say which it is proves nothing.
pub fn is_same_session(before: Option<u64>, now: Option<u64>) -> bool {
    before.is_some() && before == now
}

/// Why the source has no rows. `None` if something else went wrong, or if the session ended with the statement.
pub fn failure(reason: &Result<MissingReason>, time_limit: Duration, session_goes_on: bool) -> Option<SourceFailure> {
    let is_late = session_goes_on && matches!(reason, Ok(MissingReason::NotInTime));
    is_late.then(|| SourceFailure::not_in_time(time_limit))
}

/// The gap in place of this source, if there is such a reason.
pub fn gap(
    source: &str,
    reason: &Result<MissingReason>,
    time_limit: Duration,
    session_goes_on: bool,
) -> Option<StateSourceCoverage> {
    let failure = failure(reason, time_limit, session_goes_on)?;
    Some(StateSourceCoverage::unavailable(source.into(), failure, Some(CollectionStop::TimedOut)))
}

/// Whether as many of these sources ran out of time as the read has room for.
pub fn is_too_slow(sources: &[StateSourceCoverage]) -> bool {
    sources.iter().filter(|source| source.time_limit_ms.is_some()).count() >= MOST_LATE
}

/// Where a server that was too slow for others isn't asked for this source any more.
pub fn not_asked(source: &str) -> StateSourceCoverage {
    StateSourceCoverage::unavailable(source.into(), SourceFailure::after_slow_parts(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::ErrorCode;

    #[test]
    fn only_a_statement_that_ran_out_of_time_on_a_session_that_goes_on_leaves_a_gap() {
        let limit = Duration::from_secs(1);
        let late = Ok(MissingReason::NotInTime);
        let left = gap("runs", &late, limit, true).unwrap();
        assert!(left.is_valid(), "{left:?}");
        assert_eq!((left.source.as_str(), left.records), ("runs", 0));
        assert_eq!((left.stopped, left.time_limit_ms), (Some(CollectionStop::TimedOut), Some(1_000)));
        assert_eq!(gap("runs", &late, limit, false), None, "nobody knows whose rows the others are");
        assert!(!is_too_slow(std::slice::from_ref(&left)) && is_too_slow(&[left.clone(), left]));
        let later = not_asked("aggregates");
        assert!(later.is_valid(), "{later:?}");
        assert_eq!((later.records, later.stopped), (0, Some(CollectionStop::AfterSlowPart)));
        assert!(!is_too_slow(&[later.clone(), later]), "nobody asked for them");
        for other in [
            Ok(MissingReason::Refused { code: ErrorCode::PermissionDenied }),
            Ok(MissingReason::LimitReached),
            Err(CollectionStop::Cancelled.error()),
        ] {
            assert_eq!(gap("runs", &other, limit, true), None, "{other:?}");
        }
    }

    #[test]
    fn a_session_without_a_number_proves_nothing() {
        assert!(is_same_session(Some(1), Some(1)));
        for (before, now) in [(Some(1), Some(2)), (Some(1), None), (None, Some(1)), (None, None)] {
            assert!(!is_same_session(before, now), "{before:?} {now:?}");
        }
    }
}
