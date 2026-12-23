use culprit_model::SourceState;

#[test]
fn sharing_or_invalid_originals_withdraw_context_and_keep_explicit_unavailability_without_a_fake_zero_point() {
    let reason = culprit_model::message!("view.full_text_populations.sharing_withheld");
    let report = crate::operations::full_text_populations::unavailable(&reason);
    assert!(report.original.is_none());
    assert!(report.native_rows.is_none());
    assert_eq!(report.source.state, SourceState::Unavailable);
    assert!(report.entries.is_empty());
}
