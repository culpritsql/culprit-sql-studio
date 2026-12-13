use culprit_model::lookup_observer::observe_policy;

#[test]
fn observation_covers_roster_and_admitted_profile_access() {
    let roster = culprit_portable_roster::builtin_roster();
    let id = culprit_portable_roster::engine_ids::POSTGRES;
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
