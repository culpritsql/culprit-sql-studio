use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;
pub async fn selected_full_text_populations_preserve_original_target_scope_native_states_nulls_and_coverage<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::full_text_populations::FullTextPopulationCase::ALL {
        let (source, records) = crate::capture_fixtures::full_text_populations::full_text_population_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.reply_families(&[EvidenceFamily::OperationalSamples], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}

pub async fn a_changed_native_runtime_status_cannot_borrow_the_original_population_row_receipt<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = crate::capture_fixtures::full_text_populations::full_text_population_evidence(
        crate::capture_fixtures::full_text_populations::FullTextPopulationCase::Processing,
    );
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    let mut rows = fixture.rows.clone();
    let mut details: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
    details["status"] = json!(11);
    rows[0][column] = json!(serde_json::to_string(&details).unwrap());
    fixture.replies(vec![rows]);
    let error = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { page_rows: 1, ..Default::default() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}
