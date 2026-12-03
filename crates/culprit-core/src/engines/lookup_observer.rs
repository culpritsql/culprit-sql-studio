use std::cell::Cell;

thread_local! {
    static ROSTER_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static NATIVE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn roster() {
    ROSTER_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub(super) fn native() {
    NATIVE_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub fn observe<T>(operation: impl FnOnce() -> T) -> (T, usize, usize) {
    let before = (ROSTER_LOOKUPS.get(), NATIVE_LOOKUPS.get());
    let result = operation();
    (result, ROSTER_LOOKUPS.get() - before.0, NATIVE_LOOKUPS.get() - before.1)
}
