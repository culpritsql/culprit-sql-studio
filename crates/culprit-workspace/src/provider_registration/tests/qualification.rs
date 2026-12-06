use super::*;
use culprit_core::evidence::test_support::investigation_fixture;

#[test]
fn a_measured_catalog_without_its_selected_authority_cannot_approve_any_native_work() {
    let fixture = investigation_fixture();
    let factories = Arc::new(AtomicUsize::new(0));
    let registration =
        registration(fixture.intent.focus.target().engine(), factories.clone(), vec![fixture.recipe]).unwrap();
    assert!(registration.qualification_component().is_none());
    assert!(
        !registration
            .verify_cost(fixture.intent.qualification.measured().unwrap(), &fixture.source, &fixture.record)
            .unwrap()
    );
    assert_eq!(factories.load(Ordering::SeqCst), 0);
}
