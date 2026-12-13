use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;
const FAMILIES: &[EvidenceFamily] = &[EvidenceFamily::TuningObservations];
fn tuning_budget() -> EvidenceReadBudget {
    EvidenceReadBudget { timeout_ms: 1000, ..Default::default() }
}

pub async fn authenticated_tuning_readback_preserves_scope_counts_definitions_and_native_source_outcomes<
    H: StoreEvidenceHarness,
>() {
    for (_, source, records) in crate::capture_fixtures::tuning::tuning_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, FAMILIES, EvidenceReadBudget { page_rows: 1, ..tuning_budget() }, None)
            .await
            .unwrap();
        crate::capture_fixtures::tuning::assert_tuning_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().pages as usize, records.len());
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}

pub async fn changed_tuning_scopes_plan_ids_counts_keys_or_source_fail_the_original_warehouse_proof<
    H: StoreEvidenceHarness,
>() {
    let (source, records) =
        crate::capture_fixtures::tuning::tuning_evidence(crate::capture_fixtures::tuning::TuningCase::Complete);
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let schema = fixture.catalog.get(TelemetryStream::TuningObservations).unwrap();
    let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    for (column, pointer, value) in [
        ("Details", "/plan_scope", json!({"kind":"replica-group","id":"99"})),
        ("Details", "/plan_id", json!("99")),
        ("Details", "/failures", json!("9007199254740992")),
        ("FactKey", "", json!("forced:3:9:replica:99")),
        ("NativeSource", "", json!("foreign-source")),
    ] {
        let mut rows = fixture.rows.clone();
        if column == "Details" {
            let mut data: Value = serde_json::from_str(rows[0][details].as_str().unwrap()).unwrap();
            *data.pointer_mut(pointer).unwrap() = value;
            rows[0][details] = json!(data.to_string());
        } else {
            let index = schema.columns().iter().position(|field| field.name == column).unwrap();
            rows[0][index] = value;
        }
        fixture.replies(vec![rows]);
        let error = fixture.reader().read_capture(&fixture.range, FAMILIES, tuning_budget(), None).await.unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{column}{pointer}"
        );
    }
}

pub async fn tuning_previews_stay_gaps_until_bounded_recovery_restores_the_exact_whole_batch<
    H: StoreEvidenceHarness,
>() {
    for case in [
        crate::capture_fixtures::tuning::TuningCase::LargeDefinition,
        crate::capture_fixtures::tuning::TuningCase::LocalForcedRecovery,
    ] {
        let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(vec![fixture.rows.clone()]);
        let preview = fixture.reader().read_capture(&fixture.range, FAMILIES, tuning_budget(), None).await.unwrap();
        assert!(!preview.is_read_complete());
        assert!(preview.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::DetailInRecovery));
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.replies(vec![fixture.rows.clone()]);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                FAMILIES,
                EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..tuning_budget() },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::tuning::assert_tuning_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().recovery_objects, 1);
        assert_eq!(capture.metrics().recovery_bytes, fixture.range.manifest().batches[0].bytes);
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before + 1);
    }
}
