//! Test-only counters for policy access across the Model/Core boundary.
use std::cell::Cell;

thread_local! {
    static NATIVE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static ROSTER_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static PROFILE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn roster() {
    ROSTER_LOOKUPS.set(ROSTER_LOOKUPS.get() + 1);
}

pub(crate) fn profile() {
    PROFILE_LOOKUPS.set(PROFILE_LOOKUPS.get() + 1);
}

pub(crate) fn native() {
    NATIVE_LOOKUPS.set(NATIVE_LOOKUPS.get() + 1);
}

fn counts() -> (usize, usize, usize) {
    (ROSTER_LOOKUPS.get(), NATIVE_LOOKUPS.get(), PROFILE_LOOKUPS.get())
}

pub fn observe<T>(operation: impl FnOnce() -> T) -> (T, usize, usize) {
    let (result, roster, native, _) = observe_policy(operation);
    (result, roster, native)
}

pub fn observe_policy<T>(operation: impl FnOnce() -> T) -> (T, usize, usize, usize) {
    let (roster_before, native_before, profile_before) = counts();
    let result = operation();
    let (roster_after, native_after, profile_after) = counts();
    (result, roster_after - roster_before, native_after - native_before, profile_after - profile_before)
}
