//! What a query without an answer costs the question that it belongs to.
//!
//! A follow-up first reads who waits for whom. Each query after that adds one part, and a part that is missing never takes
//! away what the others found. This rule is the same on every engine. Only the engine knows what its server's errors mean.
use culprit_model::{Error, ErrorCode, Result, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A part that a follow-up asked for and didn't get.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MissingPart {
    pub part: AnswerPart,
    pub reason: MissingReason,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum AnswerPart {
    /// The locks that the sessions of the chain have and wait for.
    Locks,
    /// What the sessions of the chain ran.
    Statements,
    /// Whether what the end of the chain ran took the lock.
    LockTaker,
    /// The name of what was locked.
    ObjectName,
    /// How far the maintenance is that waits here.
    Progress,
    /// Which transaction without a session has the lock.
    TransactionName,
    /// Since when the transactions of the chain are open, and since when each of them waits.
    Transactions,
}

/// Why a part is missing although the question went on.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MissingReason {
    /// Its query ran into a time limit, and the server confirmed that it stopped. The next try can still bring it.
    NotInTime,
    /// The question had sent as many queries as one may, so this one wasn't sent. The next try would end there as well.
    LimitReached,
    /// The server answered its query with an error, and serves the next one.
    Refused { code: ErrorCode },
    /// The server's list doesn't say whether somebody else with a lock was in the way too.
    UnclearLock,
    /// The request waits for a lock, and the server's list has nobody in front of it.
    UnlistedHolder,
    /// The server left out a part of its list of the transactions. It has so many of at least so many that wait.
    CutList { listed: u32, waiting: u32 },
    /// So many wait for a row that Culprit didn't ask for the list of the transactions. While this server makes it, nobody
    /// else can change a row.
    LongQueue { waiting: u32 },
}

impl MissingReason {
    /// A lost connection, a stop that nobody confirmed, another server and a caller who has left end the whole question.
    /// Those come back as the error that they are. A used up number of queries doesn't: nobody sent the query, so the
    /// server and what it has said are as they were.
    ///
    /// `refused_only_this_query` says whether the server answered with this error and can go on.
    pub fn of(error: Error, refused_only_this_query: impl FnOnce(&Error) -> bool) -> Result<Self> {
        if refused_only_this_query(&error) {
            return Ok(Self::Refused { code: error.code });
        }
        // An engine says that a query ran out of time only after its server has confirmed the stop.
        match CollectionStop::from_error(&error) {
            CollectionStop::TimedOut => Ok(Self::NotInTime),
            CollectionStop::QueryLimit => Ok(Self::LimitReached),
            _ => Err(error),
        }
    }

    pub fn code(self) -> ErrorCode {
        match self {
            Self::NotInTime => ErrorCode::Timeout,
            Self::Refused { code } => code,
            Self::LimitReached => ErrorCode::QueryFailed,
            Self::UnclearLock | Self::UnlistedHolder | Self::CutList { .. } | Self::LongQueue { .. } => {
                ErrorCode::Unsupported
            }
        }
    }

    pub fn lacks_a_right(self) -> bool {
        self.code() == ErrorCode::PermissionDenied
    }
}

/// Every part is missing once at most.
pub(super) fn are_valid(missing: &[MissingPart]) -> bool {
    let parts = missing.iter().map(|one| one.part).collect::<std::collections::BTreeSet<_>>();
    parts.len() == missing.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_a_confirmed_stop_at_a_time_limit_and_an_unsent_query_cost_nothing_else() {
        let denied = Error::new(ErrorCode::PermissionDenied, "fixture denied");
        let refused = MissingReason::of(denied, |_| true).unwrap();
        assert_eq!(refused, MissingReason::Refused { code: ErrorCode::PermissionDenied });
        assert!(refused.lacks_a_right());
        // The server gave up on its own, for example because it waited for a lock. That is its answer.
        let gave_up = CollectionStop::TimedOut.error();
        assert_eq!(
            MissingReason::of(gave_up.clone(), |_| true).unwrap(),
            MissingReason::Refused { code: ErrorCode::Timeout }
        );
        assert_eq!(MissingReason::of(gave_up, |_| false).unwrap(), MissingReason::NotInTime);
        let not_sent = MissingReason::of(CollectionStop::QueryLimit.error(), |_| false).unwrap();
        assert_eq!(not_sent, MissingReason::LimitReached);
        assert!(!not_sent.lacks_a_right());
    }

    #[test]
    fn everything_else_ends_the_question() {
        for stop in [
            CollectionStop::Cancelled,
            CollectionStop::CancellationUnconfirmed,
            CollectionStop::SourceChanged,
            CollectionStop::SourceUnavailable,
            CollectionStop::Pressure,
            CollectionStop::PressureUnavailable,
            CollectionStop::ByteLimit,
        ] {
            let error = MissingReason::of(stop.error(), |_| false).unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), stop);
        }
        for code in [ErrorCode::ConnectionFailed, ErrorCode::AuthFailed] {
            let lost = Error::new(code, "fixture lost");
            assert_eq!(MissingReason::of(lost, |_| false).unwrap_err().code, code);
        }
    }
}
