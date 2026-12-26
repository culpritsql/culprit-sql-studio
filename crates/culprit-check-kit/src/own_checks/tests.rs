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
