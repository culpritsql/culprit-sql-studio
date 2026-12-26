use crate::runtime_measurement::{
    MeasurementValue, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit, WaitMeasurement,
};
use crate::{NativeIdentity, runtime_measurement::StatementReferences};

fn key() -> NativeMeasurementKey {
    NativeMeasurementKey {
        native: NativeIdentity::new("native-fragment")
            .qualified("native-plan-slot", "plan-A")
            .qualified("unrecognized-native-context", "retained-verbatim"),
        references: StatementReferences { query: None, plan: None },
        cohort: None,
    }
}

#[test]
fn absent_cohort_does_not_invent_comparison_authority_and_full_native_identity_roundtrips() {
    let mut native = key();
    assert!(native.is_valid());
    let encoded = serde_json::to_value(&native).unwrap();
    assert!(encoded["cohort"].is_null());
    assert_eq!(serde_json::from_value::<NativeMeasurementKey>(encoded).unwrap(), native);
    let original = native.native.clone();
    native.cohort = Some(NativeIdentity::new("source-declared-population").qualified("outcome", "completed"));
    let restored: NativeMeasurementKey = serde_json::from_str(&serde_json::to_string(&native).unwrap()).unwrap();
    assert_eq!(restored, native);
    assert_eq!(restored.native, original, "comparison authority never removes raw native qualifiers");
}

/// The archive would store it without its withheld part, and nobody would notice.
#[test]
fn a_measurement_is_never_named_by_something_that_a_reader_may_not_see() {
    let mut native = key();
    native.native =
        NativeIdentity { qualifiers: native.native.qualifiers, ..NativeIdentity::withheld("batch", "02AB") };
    assert!(native.native.is_valid() && !native.is_valid());
}

#[test]
fn malformed_cohort_invalidates_both_runtime_and_wait_measurements() {
    let mut native = key();
    native.cohort = Some(NativeIdentity::new(""));
    assert!(!native.is_valid());
    let runtime = crate::runtime_measurement::RuntimeMeasurement::<std::convert::Infallible> {
        key: native.clone(),
        executions: crate::Counter::new(1),
        metrics: vec![RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 1.0)],
        page_server_reads: None,
        first_execution_at: None,
        last_execution_at: None,
        is_forced: None,
    };
    assert!(!runtime.is_valid());
    let waits = WaitMeasurement {
        key: native,
        category: "native-lock".into(),
        unit: RuntimeMetricUnit::Milliseconds,
        total: Some(MeasurementValue::count(1)),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    };
    assert!(!waits.is_valid());
}
