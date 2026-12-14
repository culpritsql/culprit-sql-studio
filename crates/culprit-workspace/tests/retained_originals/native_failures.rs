use culprit_core::facts::{EngineFact, NativeFailureRead};
#[test]
fn owner_batches_reopen_in_native_order_and_refuse_duplicate_or_foreign_rows() {
    use crate::capture_fixtures::native_failures::native_failure_evidence_cases;
    use culprit_core::telemetry::TelemetryRecord;

    let rows = |records: &[TelemetryRecord]| {
        records
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!("native failure fixture shape") };
                row.clone()
            })
            .collect::<Vec<_>>()
    };
    let cases = native_failure_evidence_cases();
    for (i, (source, records)) in cases.iter().enumerate() {
        let read = NativeFailureRead::bind(source).expect("a bound native failure collection");
        let qualify = |rows: &[culprit_core::Observation]| read.restore(rows);
        let original = rows(records);
        let mut reversed = original.clone();
        reversed.reverse();
        let live = qualify(&original).unwrap();
        let restored: EngineFact = serde_json::from_slice(&serde_json::to_vec(&live).unwrap()).unwrap();
        assert_eq!(qualify(&reversed).unwrap(), restored);

        reversed.push(original[0].clone());
        assert!(qualify(&reversed).is_err());
        assert!(qualify(&rows(&cases[(i + 1) % cases.len()].1)).is_err());
    }
}
