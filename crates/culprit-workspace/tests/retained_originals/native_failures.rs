use culprit_core::facts::EngineFact;
#[test]
fn owner_batches_reopen_in_native_order_and_refuse_duplicate_or_foreign_rows() {
    use culprit_core::telemetry::TelemetryRecord;
    use culprit_protocol::CollectionTarget;
    use culprit_workspace::capture_fixtures::native_failures::native_failure_evidence_cases;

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
        let header = source.observation.snapshot().unwrap();
        let CollectionTarget::Shared(resource) = &source.target else { panic!("original owner fixture shape") };
        let qualify = |rows: &[culprit_core::Observation]| {
            EngineFact::native_failures_from_observations(
                source.target.engine(),
                header.sources[0].source.clone(),
                header.observed_from.clone(),
                header.observed_until.clone(),
                Some(resource.clone()),
                rows,
            )
        };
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
