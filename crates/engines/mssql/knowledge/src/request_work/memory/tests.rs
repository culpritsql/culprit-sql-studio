use super::ExecutionGrantResourceObservation;
use culprit_model::Counter;

#[test]
fn shared_resource_counters_preserve_signed_availability_exact_integers_zero_and_native_null() {
    let observed = ExecutionGrantResourceObservation {
        available_kibibytes: Some("-64".into()),
        granted_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        grantee_count: Some(Counter::new(0)),
        waiter_count: None,
    };
    assert!(observed.is_valid());
    let restored: ExecutionGrantResourceObservation =
        serde_json::from_value(serde_json::to_value(&observed).unwrap()).unwrap();
    assert_eq!(restored, observed);
    for value in [i64::MIN.to_string(), "0".into(), i64::MAX.to_string()] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value);
        assert!(observed.is_valid());
    }
    for value in ["9223372036854775808", "-9223372036854775809", "NaN", "1.5", "+1", "-0"] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value.into());
        assert!(!observed.is_valid(), "{value}");
    }
}
