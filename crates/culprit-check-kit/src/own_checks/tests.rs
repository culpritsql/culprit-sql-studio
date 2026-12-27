use super::{CheckPlace, in_order};
use crate::SharedCheck;

/// Two made-up engines: a shop that wants its checks around the shared ones, and a mill that has one of its own.
#[test]
fn each_engine_s_checks_stand_where_it_wants_them() {
    let shared = [
        (Some(SharedCheck::StaleStatistics), "statistics"),
        (None, "mill, not listed yet"),
        (Some(SharedCheck::Config), "settings"),
        (Some(SharedCheck::Deadlocks), "deadlocks"),
    ];
    let own = [
        (CheckPlace::Before(SharedCheck::Config), "shop: ages"),
        (CheckPlace::After(SharedCheck::Config), "shop: advice"),
        (CheckPlace::First, "shop: requests"),
        (CheckPlace::Before(SharedCheck::Config), "shop: older ages"),
        (CheckPlace::Before(SharedCheck::StaleStatistics), "mill: rows"),
    ];
    assert_eq!(
        in_order(shared, &own),
        [
            "shop: requests",
            "mill: rows",
            "statistics",
            "mill, not listed yet",
            "shop: ages",
            "shop: older ages",
            "settings",
            "shop: advice",
            "deadlocks",
        ]
    );
}

#[test]
fn an_engine_fact_must_have_one_unambiguous_observation() {
    let present = Some(12);
    let absent = None;
    let other = Some(24);
    assert_eq!(super::only_one(&[&absent, &present], Option::as_ref), Some(&12));
    assert_eq!(super::only_one(&[&absent], Option::as_ref), None);
    assert_eq!(super::only_one(&[&present, &other], Option::as_ref), None);
}
