use culprit_model::SourceState;

#[test]
fn an_invalid_original_loses_its_context_and_keeps_explicit_unavailability_without_a_fake_zero_point() {
    let reason = culprit_model::message!("view.full_text_populations.invalid");
    let report = crate::operations::full_text_populations::unavailable(&reason);
    assert!(report.original.is_none());
    assert!(report.native_rows.is_none());
    assert_eq!(report.source.state, SourceState::Unavailable);
    assert!(report.entries.is_empty());
}
