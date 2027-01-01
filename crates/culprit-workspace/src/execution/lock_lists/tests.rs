use super::*;
use culprit_core::LockWait;
use culprit_model::error::{Error, ErrorCode};
use culprit_portable_roster::{builtin_roster, engine_ids};
use culprit_protocol::CollectionStop;

const ROUTE: &str = "a";
const S: fn(u64) -> Duration = Duration::from_secs;

/// Who waits for how many seconds, and for what.
fn sessions(waits: &[(&str, &str, u64)]) -> Vec<Session> {
    let blocked = |(id, wait, seconds): &(&str, &str, u64)| {
        let waits = serde_json::json!({ "id": id, "state": "suspended", "wait": wait, "wait_ms": seconds * 1_000, "blocked_by": "50" });
        serde_json::from_value(waits).unwrap()
    };
    waits.iter().map(blocked).collect()
}

struct Live {
    lists: LockLists,
    start: Instant,
}

impl Live {
    fn new() -> Self {
        Self { lists: LockLists::default(), start: Instant::now() }
    }

    /// The sessions whose locks Live names without another list, or None if it has to ask for one.
    fn shown(&self, at: Duration, sessions: &[Session]) -> Option<Vec<String>> {
        let profile = builtin_roster().require(&engine_ids::MSSQL).unwrap();
        let last = self.lists.last(Look::Refresh, ROUTE, profile.spec(), sessions, self.start + at)?;
        Some(last.locks.into_iter().map(|lock| lock.session).collect())
    }

    /// A list that cost so much processor time.
    fn listed(&self, at: Duration, sessions: &[Session], cpu_ms: Option<u64>) {
        self.listed_for(Look::Refresh, at, sessions, cpu_ms);
    }

    fn listed_for(&self, look: Look, at: Duration, sessions: &[Session], cpu_ms: Option<u64>) {
        let waits = sessions.iter().map(|session| LockWait { session: session.id.clone(), ..Default::default() });
        let listed = ListedLocks { waits: waits.collect(), cost: ReadCost { cpu_ms, ..Default::default() } };
        let read = (self.start + at, self.start + at + Duration::from_millis(500));
        assert!(self.lists.keep(look, ROUTE, "2026-12-26T14:00:00Z", Ok(listed), read).is_ok());
    }
}

#[test]
fn an_expensive_list_is_shown_until_its_source_has_rested() {
    let live = Live::new();
    let waiting = |seconds| sessions(&[("61", "LCK_M_X", seconds)]);
    assert_eq!(live.shown(S(0), &waiting(5)), None, "nothing is known yet");
    live.listed(S(0), &waiting(5), Some(400));
    assert_eq!(live.shown(S(3), &waiting(8)), Some(vec!["61".into()]));
    assert_eq!(live.shown(S(20), &waiting(25)), Some(vec!["61".into()]), "twenty seconds after its end");
    assert_eq!(live.shown(S(21), &waiting(26)), None);
}

#[test]
fn a_cheap_list_is_read_with_every_refresh() {
    let live = Live::new();
    let waiting = |seconds| sessions(&[("61", "LCK_M_X", seconds)]);
    live.listed(S(0), &waiting(5), Some(5));
    assert_eq!(live.shown(S(3), &waiting(8)), None);
    live.listed(S(3), &waiting(8), None);
    assert_eq!(live.shown(S(5), &waiting(10)), None, "it took half a second, and no more is known");
}

#[test]
fn no_server_rests_longer_than_a_minute_from_a_list() {
    let live = Live::new();
    let waiting = |seconds| sessions(&[("61", "LCK_M_X", seconds)]);
    live.listed(S(0), &waiting(5), Some(5_000));
    assert!(live.shown(S(60), &waiting(65)).is_some());
    assert_eq!(live.shown(S(61), &waiting(66)), None);
}

/// The same session can wait for another lock by now.
#[test]
fn a_wait_that_began_after_the_list_is_shown_without_a_lock() {
    let live = Live::new();
    live.listed(S(0), &sessions(&[("61", "LCK_M_X", 5), ("62", "LCK_M_X", 5)]), Some(400));
    let later = sessions(&[("61", "LCK_M_X", 1), ("62", "LCK_M_X", 8), ("63", "LCK_M_S", 1)]);
    assert_eq!(live.shown(S(3), &later), Some(vec!["62".into()]));
    let mut unknown = sessions(&[("62", "LCK_M_X", 8)]);
    unknown[0].wait_ms = None;
    assert_eq!(live.shown(S(3), &unknown), Some(vec![]), "nobody knows whether it's the same wait");
}

#[test]
fn a_new_wait_for_a_definition_brings_one_more_list_and_then_the_source_rests_again() {
    for wait in ["LCK_M_SCH_M", "LCK_M_SCH_S"] {
        let live = Live::new();
        live.listed(S(0), &sessions(&[("61", "LCK_M_X", 5)]), Some(400));
        let changed = |seconds: u64| sessions(&[("61", "LCK_M_X", 5 + seconds), ("62", wait, seconds - 2)]);
        assert_eq!(live.shown(S(3), &changed(3)), None);
        live.listed(S(3), &changed(3), Some(400));
        assert_eq!(live.shown(S(5), &changed(5)), Some(vec!["61".into(), "62".into()]));
        let another = sessions(&[("62", wait, 5), ("63", wait, 0)]);
        assert_eq!(live.shown(S(8), &another), Some(vec!["62".into()]), "only one, however many come");
        assert_eq!(live.shown(S(24), &another), None, "then as before");
        live.listed(S(24), &another, Some(400));
        assert_eq!(live.shown(S(26), &sessions(&[("64", wait, 1)])), None);
    }
}

/// Whoever asks gets a new list. The view goes on with that one, and it still has the early one for a new wait.
#[test]
fn a_look_that_somebody_asks_for_never_shows_an_earlier_list() {
    let live = Live::new();
    let waiting = |seconds| sessions(&[("61", "LCK_M_X", seconds)]);
    live.listed(S(0), &waiting(5), Some(400));
    let profile = builtin_roster().require(&engine_ids::MSSQL).unwrap();
    let asked = live.lists.last(Look::Asked, ROUTE, profile.spec(), &waiting(8), live.start + S(3));
    assert!(asked.is_none());
    live.listed_for(Look::Asked, S(3), &waiting(8), Some(400));
    assert_eq!(live.shown(S(22), &waiting(27)), Some(vec!["61".into()]), "it rests from the newer one");
    assert_eq!(live.shown(S(5), &sessions(&[("62", "LCK_M_SCH_M", 1)])), None);
}

/// A list that took so long and brought nothing.
fn failed(live: &Live, took: Duration, error: Error) {
    let read = (live.start, live.start + took);
    assert!(live.lists.keep(Look::Refresh, ROUTE, "2026-12-26T14:00:00Z", Err(error), read).is_err());
}

/// The server doesn't say what a list cost that it didn't finish, and an open view asks again and again.
#[test]
fn a_list_that_failed_costs_as_much_rest_as_one_that_worked_the_whole_time() {
    let waiting = |seconds| sessions(&[("61", "LCK_M_X", seconds)]);
    let [finished, stopped] = [Live::new(), Live::new()];
    finished.listed(S(0), &waiting(5), Some(500));
    failed(&stopped, Duration::from_millis(500), CollectionStop::TimedOut.error());
    for live in [&finished, &stopped] {
        assert!(live.shown(S(25), &waiting(30)).is_some());
        assert_eq!(live.shown(S(26), &waiting(31)), None);
    }
    let longer = Live::new();
    failed(&longer, S(4), CollectionStop::TimedOut.error());
    assert!(longer.shown(S(63), &waiting(68)).is_some());
    assert_eq!(longer.shown(S(64), &waiting(69)), None, "never longer than a minute");
}

/// Nobody has seen the locks, so they have no time.
#[test]
fn a_list_that_failed_leaves_its_reason_and_never_a_time() {
    let profile = builtin_roster().require(&engine_ids::MSSQL).unwrap();
    let waiting = sessions(&[("61", "LCK_M_X", 9)]);
    let refused = Error::new(ErrorCode::PermissionDenied, "the server's own words");
    for (error, why) in [
        (CollectionStop::TimedOut.error(), "Culprit's question about the locks of these sessions ran out of time."),
        (refused, "Lock details were unavailable: Permission denied"),
    ] {
        let live = Live::new();
        failed(&live, Duration::from_millis(500), error);
        let last = |route| live.lists.last(Look::Refresh, route, profile.spec(), &waiting, live.start + S(5));
        let LastList { locks, note } = last(ROUTE).unwrap();
        assert!(locks.is_empty());
        let says = format!("The locks are missing here, and Culprit asks for them again in 20.5 s. {why}");
        assert_eq!(note.as_str(), says);
        assert!(last("b").is_none(), "another source");
    }
}
