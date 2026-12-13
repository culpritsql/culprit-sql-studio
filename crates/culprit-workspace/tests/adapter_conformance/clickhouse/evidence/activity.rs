use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;

#[tokio::test]
async fn activity_readback_preserves_exact_originals_unknowns_empty_populations_and_native_coverage() {
    for (source, records) in culprit_workspace::capture_fixtures::activity::activity_evidence_cases()
        .into_iter()
        .chain([culprit_workspace::capture_fixtures::activity::scalar_blocking_activity_evidence()])
        .chain(culprit_workspace::capture_fixtures::source_partitions::instance_activity_evidence_cases())
    {
        let fixture =
            Fixture::new_for_stream(source.clone(), records.clone(), TelemetryStream::ActivityObservations).await;
        fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
        let capture = fixture
            .reader
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::ActivityObservations],
                EvidenceReadBudget { page_rows: 1, ..Default::default() },
                None,
            )
            .await
            .unwrap();
        culprit_workspace::capture_fixtures::activity::assert_activity_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().pages as usize, records.len());
        assert_eq!(fixture.catalog.get(TelemetryStream::ActivityObservations).unwrap().table(), "CulpritActivityV1");
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
        if let Some(first) = fixture.rows.first() {
            let schema = fixture.catalog.get(TelemetryStream::ActivityObservations).unwrap();
            let column = schema.columns().iter().position(|column| column.name == "ActivityFacts").unwrap();
            for (pointer, value) in [
                ("/statement_identity/qualifiers/database_id", json!("another-native-database")),
                ("/open_transactions", json!(0)),
                ("/scope", json!("session-database")),
            ] {
                let mut changed = first.clone();
                let mut facts: Value = serde_json::from_str(changed[column].as_str().unwrap()).unwrap();
                *facts.pointer_mut(pointer).unwrap() = value;
                changed[column] = json!(serde_json::to_string(&facts).unwrap());
                fixture.replies(vec![vec![changed]]);
                let error = fixture
                    .reader
                    .read_capture(
                        &fixture.range,
                        &[EvidenceFamily::ActivityObservations],
                        EvidenceReadBudget::default(),
                        None,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
                assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
            }
        }
    }
}
