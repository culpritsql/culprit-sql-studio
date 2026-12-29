//! The collector's wall clock.

use chrono::{DateTime, Utc};

/// How many seconds a test has set the clock back.
#[cfg(any(test, feature = "test-support"))]
static SET_BACK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Whoever moves Tokio's clock on beside a real server gets ahead of that server, which can't say yet what happens until
/// then. So the collector begins behind it, as one does whose clock is slow. Set back only what has not read the clock yet.
#[cfg(any(test, feature = "test-support"))]
pub fn set_back(by: std::time::Duration) {
    SET_BACK.store(by.as_secs() as i64, std::sync::atomic::Ordering::Relaxed);
}

/// In tests it moves with Tokio's clock, so that a paused one can carry the collector through a whole day.
#[cfg(any(test, feature = "test-support"))]
pub fn now() -> DateTime<Utc> {
    use std::{sync::LazyLock, time::Instant};
    static STARTED: LazyLock<(Instant, DateTime<Utc>)> = LazyLock::new(|| (Instant::now(), Utc::now()));
    let (instant, wall) = *STARTED;
    let wall = wall - chrono::TimeDelta::seconds(SET_BACK.load(std::sync::atomic::Ordering::Relaxed));
    let now = tokio::time::Instant::now().into_std();
    match now.checked_duration_since(instant) {
        Some(later) => wall + later,
        None => wall - instant.duration_since(now),
    }
}
#[cfg(not(any(test, feature = "test-support")))]
pub fn now() -> DateTime<Utc> {
    Utc::now()
}
