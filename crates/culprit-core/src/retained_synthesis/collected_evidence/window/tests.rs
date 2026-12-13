use super::{DeliveryProblem, admit_input};

#[test]
fn pure_input_byte_admission_counts_the_whole_scalar_and_refuses_without_a_native_or_archive_owner() {
    let value = "private-input-canary".repeat(100);
    let mut remaining = 128;
    let error = admit_input(&value, &mut remaining).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
    assert_eq!(remaining, 128);
    assert!(!serde_json::to_string(&error).unwrap().contains("private-input-canary"));
}
