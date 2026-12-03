use std::cell::Cell;

thread_local! {
    static ROSTER_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static NATIVE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static PROFILE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn roster() {
    ROSTER_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub(super) fn native() {
    NATIVE_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub(super) fn profile() {
    PROFILE_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub fn observe<T>(operation: impl FnOnce() -> T) -> (T, usize, usize) {
    let (result, roster, native, _) = observe_policy(operation);
    (result, roster, native)
}

pub fn observe_policy<T>(operation: impl FnOnce() -> T) -> (T, usize, usize, usize) {
    let before = (ROSTER_LOOKUPS.get(), NATIVE_LOOKUPS.get(), PROFILE_LOOKUPS.get());
    let result = operation();
    (result, ROSTER_LOOKUPS.get() - before.0, NATIVE_LOOKUPS.get() - before.1, PROFILE_LOOKUPS.get() - before.2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_covers_tag_iteration_and_both_profile_accessors() {
        let roster = crate::builtin_roster();
        let id = crate::Engine::Postgres;
        let owner = roster.require(&id).unwrap();
        assert_eq!(
            observe_policy(|| {
                assert_eq!(roster.resolve_tag("postgres").unwrap().id(), id);
                assert!(roster.engines().any(|entry| entry == owner));
                assert!(std::ptr::eq(id.spec(), owner.spec()));
                let _ = crate::native_spec(id);
            }),
            ((), 2, 1, 2)
        );
    }
}
