use std::cell::Cell;

thread_local! {
    static NATIVE_LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn native() {
    NATIVE_LOOKUPS.with(|count| count.set(count.get() + 1));
}

pub fn observe<T>(operation: impl FnOnce() -> T) -> (T, usize, usize) {
    let (result, roster, native, _) = observe_policy(operation);
    (result, roster, native)
}

pub fn observe_policy<T>(operation: impl FnOnce() -> T) -> (T, usize, usize, usize) {
    let (roster_before, profile_before) = culprit_model::lookup_observer::counts();
    let native_before = NATIVE_LOOKUPS.get();
    let result = operation();
    let (roster_after, profile_after) = culprit_model::lookup_observer::counts();
    (result, roster_after - roster_before, NATIVE_LOOKUPS.get() - native_before, profile_after - profile_before)
}

#[cfg(test)]
mod tests {
    use super::{Cell, NATIVE_LOOKUPS, observe_policy};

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
            ((), 2, 1, 1)
        );
    }
}
