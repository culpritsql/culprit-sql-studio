//! What follows a try in vain: another capture only if it has something new to say.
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
    let mut was_in_vain = false;
    for minute in (0..30).step_by(3) {
        // The hour before has the same slow plan, so a rest of it ends soon after the next hour closed.
        let shard = Shard { slow: ["every-13".to_owned()].into(), first_hour: 8, ..Shard::new(TOP_PLANS + 12) };
        run(&shard, &["pool"], at("09:01:00") + TimeDelta::minutes(minute), at("10:40:00")).await;
        let captures = first_hour(&shard);
        let is_late = |capture: &Captured| (late..late + TimeDelta::minutes(10)).contains(&capture.at);
        assert!(captures.iter().any(is_late), "{minute}: {captures:?}");
        let tries = shard.tries("09", "every-13");
        was_in_vain |= tries.iter().filter(|tried| (closed..late).contains(tried)).any(|tried| {
            let next = captures.iter().find(|capture| capture.at > *tried);
            next.is_some_and(|capture| capture.at >= late)
        });
    }
    assert!(was_in_vain, "no try was in vain between the end of the hour and its last counters");
}
