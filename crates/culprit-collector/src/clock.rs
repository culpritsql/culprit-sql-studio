//! The collector's wall clock.

use chrono::{DateTime, Utc};

/// In tests it moves with Tokio's clock, so that a paused one can carry the collector through a whole day.
#[cfg(any(test, feature = "test-support"))]
pub fn now() -> DateTime<Utc> {
    use std::{sync::LazyLock, time::Instant};
    static STARTED: LazyLock<(Instant, DateTime<Utc>)> = LazyLock::new(|| (Instant::now(), Utc::now()));
    let (instant, wall) = *STARTED;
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
