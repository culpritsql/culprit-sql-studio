//! From when on a trouble is worth an incident.
//!
//! Every busy database has short waits all the time. What stays below its limit isn't lost: its rows keep it, and other
//! evidence can refer to it. It only opens no incident and asks no further question. An incident that is already open
//! goes on below the limit.
use culprit_model::Counter;

/// What the owner of a trigger declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentLimit {
    Wait(WaitLimit),
}

/// Either of the two is enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitLimit {
    /// One session has waited for this long.
    pub lasts_ms: u64,
    /// So many sessions wait for the same thing at once. `None` if they share nothing.
    pub at_once: Option<u32>,
}

/// What one poll shows of everybody who waits for the same thing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitExtent {
    pub sessions: u32,
    /// `None` if the server measures no time.
    pub longest: Option<Counter>,
    /// The server measures no time for one of them, and the poll before showed the same request in the same wait.
    pub seen_twice: bool,
}

impl WaitLimit {
    /// Somebody waits for what others hold or do, such as a lock, a page, storage or the client.
    pub const WAIT: Self = Self { lasts_ms: 1_000, at_once: Some(5) };

    pub fn is_reached_by(self, seen: WaitExtent) -> bool {
        seen.seen_twice
            || seen.longest.is_some_and(|longest| longest.get() >= self.lasts_ms)
            || self.at_once.is_some_and(|least| seen.sessions >= least)
    }
}

#[cfg(test)]
mod tests {
    use super::{Counter, WaitLimit, WaitExtent};

    fn seen(sessions: u32, longest: Option<u64>) -> WaitExtent {
        WaitExtent { sessions, longest: longest.map(Counter::new), seen_twice: false }
    }

    #[test]
    fn a_second_or_five_sessions_are_worth_an_incident() {
        for (sessions, longest, worth) in [
            (4, Some(999), false),
            (1, Some(1_000), true),
            (5, Some(0), true),
            (4, None, false),
            (5, None, true),
            (0, None, false),
        ] {
            let reached = WaitLimit::WAIT.is_reached_by(seen(sessions, longest));
            assert_eq!(reached, worth, "{sessions} sessions, {longest:?} ms");
        }
    }

    #[test]
    fn sessions_that_share_nothing_count_only_by_time() {
        let alone = WaitLimit { at_once: None, ..WaitLimit::WAIT };
        assert!(!alone.is_reached_by(seen(500, Some(999))));
        assert!(alone.is_reached_by(seen(1, Some(1_000))));
    }

    #[test]
    fn a_time_that_nobody_measures_is_long_enough_when_two_polls_saw_it() {
        let again = WaitExtent { seen_twice: true, ..seen(1, None) };
        assert!(WaitLimit::WAIT.is_reached_by(again));
    }
}
