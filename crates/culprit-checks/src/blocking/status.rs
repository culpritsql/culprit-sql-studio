//! How urgent blocking is, from how many sessions wait and for how long.
use culprit_model::reports::dashboard::TileStatus;

pub(crate) fn blocking_status(waiters: u32, longest_wait_ms: Option<f64>) -> TileStatus {
    const BAD_MS: f64 = 30_000.0;
    const WATCH_MS: f64 = 1_000.0;
    const WATCH_WAITERS: u32 = 5;
    if longest_wait_ms.is_some_and(|ms| ms >= BAD_MS) {
        TileStatus::Bad
    } else if waiters >= WATCH_WAITERS || longest_wait_ms.is_some_and(|ms| ms >= WATCH_MS) {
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
