//! Source-neutral native acceptance reuses the SAME Outbox/archive EOF and installed Gold synthesis owners.
use super::*;
use std::{path::Path, sync::Arc, time::Duration};
pub(super) mod archive;
pub(super) mod history;
pub(super) mod synthesis;

/// Activity finds incidents, so the default schedule polls it each minute. Settings and counters wait longer.
pub(super) fn default_period(schedule: &str) -> u32 {
    if schedule.ends_with(".activity") { MIN_ACTIVITY_POLL_SECONDS } else { STANDARD_PERIOD_SECONDS }
}

mod case {
    use culprit_model::{error::Result, error_detail::CollectionStop};

    use super::*;
    pub fn require_active(cancellation: &CancellationToken) -> Result<()> {
        if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
    }
    pub async fn admitted<T>(
        cancellation: &CancellationToken,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        require_active(cancellation)?;
        work.await
    }
}
