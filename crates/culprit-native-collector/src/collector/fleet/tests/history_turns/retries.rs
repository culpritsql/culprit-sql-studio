//! What follows a try in vain: another capture only if it has something new to say, and no other try while the server may
//! not be asked.
use super::*;

const SLOW: &str = "09-13";

fn first_hour(shard: &Shard) -> Vec<Captured> {
    shard.by_hour().remove(&("db0".to_owned(), "09".to_owned())).unwrap()
}

/// The hour from 9 lacks nothing but one top plan.
fn with_a_slow_plan() -> Shard {
    Shard { slow: [SLOW.to_owned()].into(), first_hour: 9, ..Shard::new(TOP_PLANS + 12) }
}

#[tokio::test]
async fn a_try_that_brings_nothing_is_followed_by_a_capture_only_if_its_reason_or_the_plan_is_new() {
    for news in [None, Some(News::Reason), Some(News::Version)] {
        let mut shard = with_a_slow_plan();
        let root = tempfile::tempdir().unwrap();
        run_in(root.path(), &shard, &["pool"], at("10:01:00"), at("10:12:00")).await;
        assert_eq!(shard.tries("09", SLOW).len(), 1);
        shard.news = news;
        run_in(root.path(), &shard, &["pool"], at("10:12:00"), at("11:30:00")).await;
        let tried = shard.tries("09", SLOW)[1];
        let captures = first_hour(&shard);
        let next = captures.iter().find(|capture| capture.at > tried).map(|capture| capture.at - tried);
        let is_soon = next.is_some_and(|waited| waited < TimeDelta::minutes(2));
        assert_eq!(is_soon, news.is_some(), "{news:?}: {next:?} after {tried}");
        let is_complete = captures.last().unwrap().missing.is_empty();
        assert_eq!(is_complete, news == Some(News::Version), "{news:?}: {captures:?}");
    }
}

/// A server saves the last counters of an hour some minutes after its end.
#[tokio::test]
async fn late_counters_are_read_although_a_try_shortly_before_them_was_in_vain() {
    let (closed, late) = (at("10:00:00"), at("10:15:00"));
    let mut in_vain = vec![];
    for minute in (0..60).step_by(6) {
        // The hour before has the same slow plan, so a rest of it ends soon after the next hour closed. Nothing else is
        // missing, or the other plans would bring a capture sooner.
        let shard = Shard { slow: ["every-13".to_owned()].into(), first_hour: 8, ..Shard::new(TOP_PLANS) };
        run(&shard, &["pool"], at("09:01:00") + TimeDelta::minutes(minute), at("10:40:00")).await;
        let captures = first_hour(&shard).iter().map(|capture| capture.at).collect::<Vec<_>>();
        let tries = shard.tries("09", "every-13");
        // Another try of the plan can go before them, which takes some minutes on a server that is spared.
        let is_late = |at: &DateTime<Utc>| (late..late + TimeDelta::minutes(12)).contains(at);
        assert!(captures.iter().any(is_late), "{minute}: captures at {captures:?}, tries at {tries:?}");
        let next = |tried: &DateTime<Utc>| captures.iter().find(|at| *at > tried);
        let is_in_vain = |tried: &DateTime<Utc>| next(tried).is_some_and(|at| *at >= late);
        in_vain.extend(tries.into_iter().filter(|tried| (closed..late).contains(tried) && is_in_vain(tried)));
    }
    assert!(!in_vain.is_empty(), "no try was in vain between the end of the hour and its last counters");
}

/// The load of the server matters more than a missing plan. After the wait the plan is asked for once, and that try counts
/// from its own time.
#[tokio::test]
async fn a_busy_server_and_an_unconfirmed_read_stop_every_try_and_shorten_no_rest() {
    let times = at("10:12:00")..at("10:50:00");
    for stop in [Stop::Busy, Stop::Unconfirmed] {
        let shard = Shard { stopped: Some((stop, times.clone())), ..with_a_slow_plan() };
        run(&shard, &["west", "east"], at("10:01:00"), at("12:00:00")).await;
        let tries = shard.tries("09", SLOW);
        assert!(tries[0] < times.start && tries[0] + TimeDelta::minutes(15) < times.end, "{stop:?}: {tries:?}");
        assert!(tries[1] >= times.end, "{stop:?}: {tries:?}");
        assert!(first_hour(&shard).iter().all(|capture| !times.contains(&capture.at)), "{stop:?}");
        let rest = tries[2] - tries[1];
        assert!((30..40).contains(&rest.num_minutes()), "{stop:?}: {tries:?}");
        // The busy server is asked whether it still is, and less often each time.
        let refused = shard.refused.lock().unwrap().len();
        assert!(if stop == Stop::Busy { (2..=8).contains(&refused) } else { refused == 0 }, "{stop:?}: {refused}");
    }
}
