//! From when on a trouble is worth an incident.
//!
//! Every busy database has short waits all the time. What stays below its limit isn't lost: its rows keep it, and other
//! evidence can refer to it. It only opens no incident and asks no further question. An incident that is already open
//! goes on below the limit.
use culprit_model::{Counter, wait_resources::ObservedWaitResource};
use std::borrow::Cow;

/// What the owner of a trigger declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentLimit {
    Wait(WaitLimit),
}

/// What the owner of a trouble says about it.
pub trait Trouble {
    /// From when on it opens an incident. `None` where nothing here has to decide that.
    fn incident_limit(&self) -> Option<IncidentLimit>;
    /// What this request has in common with others in the same trouble, in the words of its owner. It is only compared.
    /// `None` if it shares nothing.
    fn shared_trouble(&self) -> Option<Cow<'_, str>>;
    /// What many requests wait for at once, each of them only for a moment. One poll without such a wait says little.
    fn contended_resource(&self) -> Option<&ObservedWaitResource>;
}

/// Either of the two is enough. Many sessions that wait at once count only if they still do in the next poll, because
/// any busy database has such a moment now and then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitLimit {
    /// One session has waited for this long.
    pub lasts_ms: u64,
    /// So many sessions wait for the same thing at once. `None` if they share nothing.
    pub at_once: Option<u32>,
}

/// What the polls show of everybody who waits for the same thing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitExtent {
    pub sessions: u32,
    /// `None` if the server measures no time.
    pub longest: Option<Counter>,
    /// The server measures no time for one of them, and the poll before showed the same request in the same wait.
    pub seen_twice: bool,
    /// The complete poll before also showed as many sessions as the limit asks for. They can have been others.
    pub crowded_before: bool,
}

impl WaitLimit {
    /// Somebody waits for what others hold or do, such as a lock, a page, storage or the client.
    pub const WAIT: Self = Self { lasts_ms: 1_000, at_once: Some(5) };

    pub fn is_reached_by(self, seen: WaitExtent) -> bool {
        seen.seen_twice || self.is_long(seen.longest) || seen.crowded_before && self.is_crowd(seen.sessions)
    }

    pub fn is_long(self, longest: Option<Counter>) -> bool {
        longest.is_some_and(|longest| longest.get() >= self.lasts_ms)
    }

    pub fn is_crowd(self, sessions: u32) -> bool {
        self.at_once.is_some_and(|least| sessions >= least)
    }
}

#[cfg(test)]
mod tests {
    use super::{Counter, WaitExtent, WaitLimit};

    fn seen(sessions: u32, longest: Option<u64>, crowded_before: bool) -> WaitExtent {
        WaitExtent { sessions, longest: longest.map(Counter::new), seen_twice: false, crowded_before }
    }

    #[test]
    fn a_second_or_five_sessions_in_two_polls_are_worth_an_incident() {
        for (sessions, longest, crowded_before, worth) in [
            (1, Some(1_000), false, true),
            (4, Some(999), true, false),
            (5, Some(999), false, false),
            (5, Some(0), true, true),
            (4, None, true, false),
            (5, None, false, false),
            (5, None, true, true),
            (0, None, false, false),
        ] {
            let reached = WaitLimit::WAIT.is_reached_by(seen(sessions, longest, crowded_before));
            assert_eq!(reached, worth, "{sessions} sessions, {longest:?} ms, crowded before: {crowded_before}");
        }
    }

    #[test]
    fn sessions_that_share_nothing_count_only_by_time() {
        let alone = WaitLimit { at_once: None, ..WaitLimit::WAIT };
        assert!(!alone.is_reached_by(seen(500, Some(999), true)));
        assert!(alone.is_reached_by(seen(1, Some(1_000), false)));
    }

    #[test]
    fn a_time_that_nobody_measures_is_long_enough_when_two_polls_saw_it() {
        let again = WaitExtent { seen_twice: true, ..seen(1, None, false) };
        assert!(WaitLimit::WAIT.is_reached_by(again));
    }
}
