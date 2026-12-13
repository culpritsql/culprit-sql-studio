//! A window counts sessions, while its time maxima range over all measured requests.
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticCaptureRef, WindowActivityPoint, WindowNativeClock,
    activity::{ActivityFrameEntry, ActivityIndex, ActivityLock, ActivityPoint, ActivitySession},
};

pub fn window<S: ActivitySession, L: ActivityLock, B>(
    rows: &ActivityIndex<'_, ActivityPoint<S, L>>,
    original: DiagnosticCaptureRef,
    native_clock: WindowNativeClock,
    read_complete: bool,
    blocking: Option<B>,
) -> WindowActivityPoint<B> {
    let waiting = |row: &ActivityPoint<S, L>| row.waiting_on_lock == Some(true);
    let elapsed = |value: &str| value.parse::<u64>().ok();
    let observations = rows.by_key().values();
    WindowActivityPoint {
        original,
        native_clock,
        read_complete,
        active_sessions: rows.sessions_with(|row| !row.idle),
        // A measured lock wait is positive evidence even when its owner is not visible.
        blocked_sessions: rows
            .sessions_with(|row| waiting(row) || row.blocking_owners().iter().any(ActivityWaitOwner::is_blocker)),
        idle_in_transaction_sessions: rows.sessions_with(|row| {
            row.idle && (row.open_transactions.is_some_and(|count| count > 0) || row.transaction_age_ms.is_some())
        }),
        waiting_on_lock_sessions: rows.sessions_with(waiting),
        max_elapsed_ms: observations.clone().filter_map(|row| row.elapsed_ms.as_deref().and_then(elapsed)).max(),
        max_wait_ms: observations
            .clone()
            .filter_map(|row| row.wait.as_ref()?.elapsed_ms.as_deref().and_then(elapsed))
            .max(),
        max_transaction_age_ms: observations
            .filter_map(|row| row.transaction_age_ms.as_deref().and_then(elapsed))
            .max(),
        blocking,
    }
}
