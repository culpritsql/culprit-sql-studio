//! How urgent blocking is, from how many sessions wait and for how long.
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{Counter, reports::dashboard::TileStatus};
use culprit_protocol::collector_fleet::BLOCKED_AFTER_MS;

pub(crate) fn blocking_status(waiters: u32, longest_wait_ms: Option<f64>) -> TileStatus {
    let longest = longest_wait_ms.map(|ms| Counter::new(ms as u64));
    if longest_wait_ms.is_some_and(|ms| ms >= f64::from(BLOCKED_AFTER_MS)) {
        TileStatus::Bad
    } else if WaitLimit::WAIT.is_long(longest) || WaitLimit::WAIT.is_crowd(waiters) {
        TileStatus::Watch
    } else {
        TileStatus::Info
    }
}

#[cfg(test)]
mod tests {
    use super::{TileStatus, blocking_status};

    #[test]
    fn a_long_wait_is_bad_and_a_second_or_five_waiters_is_worth_watching() {
        for (waiters, longest_wait_ms, status) in [
            (1, Some(30_000.0), TileStatus::Bad),
            (1, Some(29_999.0), TileStatus::Watch),
            (1, Some(1_000.0), TileStatus::Watch),
            (4, Some(999.0), TileStatus::Info),
            (5, Some(999.0), TileStatus::Watch),
            (5, None, TileStatus::Watch),
            (4, None, TileStatus::Info),
        ] {
            assert_eq!(blocking_status(waiters, longest_wait_ms), status, "{waiters} waiting, {longest_wait_ms:?} ms");
        }
    }
}
