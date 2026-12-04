use std::cell::Cell;

thread_local! {
    static ROSTER_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static NATIVE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
    static PROFILE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn native() {
    NATIVE_LOOKUPS.with(|count| count.set(count.get() + 1));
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
    fn observation_covers_roster_and_admitted_profile_access() {
        let roster = culprit_portable_roster::builtin_roster();
        let id = crate::engine_ids::POSTGRES;
        let owner = roster.require(&id).unwrap();
        assert_eq!(
            observe_policy(|| {
                assert_eq!(roster.resolve_tag("postgres").unwrap().id(), id);
                assert!(roster.engines().any(|entry| entry == owner));
                let _ = owner.spec();
                let _ = crate::engines::native_spec_for_id(&id);
            }),
            ((), 0, 1, 0)
        );
    }
}
