use super::{
    Decoded, NativeMeasurementKey, ProjectedRow, Runtime, RuntimeMeasurement, RuntimeMetricUnit, WaitMeasurement, Waits,
};
use culprit_model::{
    NativeIdentity,
    runtime_measurement::{MeasurementValue, StatementReferences},
};
use culprit_protocol::EvidenceGapReason;
use serde_json::{Value, json};

fn key() -> NativeMeasurementKey {
    NativeMeasurementKey {
        native: NativeIdentity::new("measurement-fragment"),
        references: StatementReferences::default(),
        cohort: Some(NativeIdentity::new("measurement-cohort")),
    }
}

#[test]
fn runtime_reconstruction_keeps_exact_counts_and_requires_present_nullable_columns() {
    let original = RuntimeMeasurement {
        key: key(),
        executions: culprit_model::Counter::new(9_007_199_254_740_993),
        metrics: vec![],
        page_server_reads: Some(Box::new(vec![2_u64, 5])),
        is_forced: Some(true),
        first_execution_at: None,
        last_execution_at: None,
    };
    let mut row = ProjectedRow::default();
    Runtime::project(&original, &mut row).unwrap();
    let mut values = serde_json::to_value(row).unwrap();
    assert_eq!(values["Executions"], "9007199254740993");
    assert_eq!(values["NativeCohort"]["id"], "measurement-cohort");
    let Decoded::Record(decoded) = Runtime::decode::<Vec<u64>>(values.as_object().unwrap()).unwrap() else { panic!() };
    assert_eq!(*decoded, original);
    assert!(matches!(
        Runtime::decode::<String>(values.as_object().unwrap()).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
    let fields = values.as_object_mut().unwrap();
    assert_eq!(fields.remove("FirstExecutionAt"), Some(Value::Null));
    assert!(Runtime::decode::<Vec<u64>>(fields).is_err());
}

#[test]
fn wait_units_and_native_labels_round_trip_without_adding_a_last_value() {
    let original = WaitMeasurement {
        key: key(),
        category: "3".into(),
        unit: RuntimeMetricUnit::Picoseconds,
        total: Some(MeasurementValue::count(9_007_199_254_740_993)),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: Some("Native category".into()),
        outcome_description: None,
    };
    let mut row = ProjectedRow::default();
    Waits::project(&original, &mut row).unwrap();
    let mut values = serde_json::to_value(row).unwrap();
    assert_eq!(values["TimeUnit"], "picoseconds");
    let Decoded::Record(decoded) = Waits::decode(values.as_object().unwrap()).unwrap() else { panic!() };
    assert_eq!(*decoded, original);
    let without = WaitMeasurement { total: None, ..original };
    let mut row = ProjectedRow::default();
    Waits::project(&without, &mut row).unwrap();
    let without_total = serde_json::to_value(row).unwrap();
    assert_eq!(without_total["TotalWait"], Value::Null);
    let Decoded::Record(decoded) = Waits::decode(without_total.as_object().unwrap()).unwrap() else { panic!() };
    assert_eq!(*decoded, without);
    values["TimeUnit"] = json!("unsupported-time-unit");
    assert!(matches!(
        Waits::decode(values.as_object().unwrap()).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
    values["TimeUnit"] = Value::Null;
    assert!(Waits::decode(values.as_object().unwrap()).is_err());
}
