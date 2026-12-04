//! Test-only counters for policy access across the Model/Core boundary.
use std::cell::Cell;

thread_local! {
    static ROSTER_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static PROFILE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn roster() {
    ROSTER_LOOKUPS.set(ROSTER_LOOKUPS.get() + 1);
}

pub(crate) fn profile() {
    PROFILE_LOOKUPS.set(PROFILE_LOOKUPS.get() + 1);
}

pub fn counts() -> (usize, usize) {
    (ROSTER_LOOKUPS.get(), PROFILE_LOOKUPS.get())
}
