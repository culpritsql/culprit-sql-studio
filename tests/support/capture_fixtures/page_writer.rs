//! Shared assertion for the native decoder test and the installed page-writer archive.
use culprit_core::telemetry::*;

pub fn focused_role_matches(
    result: &ActivityWaitFocusResult,
    original: &ActivityWaitFocus,
    page: &PageWaitObservation,
    counter_role: Option<bool>,
) -> bool {
    // The generic snapshot context retains no focused role. This exact authenticated Matched result records
    // the focused producer's native role comparison; it does not fill or default that generic context.
    result.focus == *original
        && result.permits_page_lookup()
        && result.accepts_observation(page)
        && result.focus.participant().database_writable.is_some_and(|role| Some(role) == counter_role)
}
