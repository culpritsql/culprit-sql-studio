use super::*;
use crate::capture_fixtures::derived_diagnoses::DerivedRows;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
const GOLD: [EvidenceFamily; 3] =
    [EvidenceFamily::DerivedIncidents, EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges];

pub async fn all_materialized_gold_outputs_reuse_original_projection_proofs_with_partial_and_shared_inputs<
    H: StoreEvidenceHarness,
>() {
    for (source, records) in crate::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.replies(GOLD.into_iter().map(|family| fixture.rows_for(family)).collect());
        let captured = fixture.reader().read_capture(&fixture.range, &GOLD, budget(), None).await.unwrap();
        crate::capture_fixtures::derived_diagnoses::assert_derived_capture(&captured, &source, &records);
        assert_eq!(captured.metrics().selected_rows, 3);
        assert_eq!(captured.metrics().queries, 5, "one publication, membership and three selected data pages");
        assert!(
            matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall),
            "no substitute native payload reader may run"
        );
    }
}
pub async fn absent_finding_or_change_rows_remain_missing_and_changed_details_or_clocks_cannot_verify<
    H: StoreEvidenceHarness,
>() {
    let (source, output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    let records = output.into_records().collect::<Vec<_>>();
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    for family in [EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges] {
        fixture.replies(vec![vec![]]);
        let captured = fixture.reader().read_capture(&fixture.range, &[family], budget(), None).await.unwrap();
        assert!(!captured.is_read_complete());
        assert!(captured.records().is_empty());
        assert_eq!(captured.captured_rows(family.stream()), Some(1));
        assert_eq!(captured.metrics().selected_rows, 1);
        assert!(captured.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
        assert_eq!(captured.derived_description().unwrap().counts.findings, 1);
        assert_eq!(captured.derived_description().unwrap().counts.changes, 1);
        let schema = fixture.catalog.get(family.stream()).unwrap();
        for column in ["Details", "RecordedAt"] {
            let mut rows = fixture.rows_for(family);
            let position = schema.columns().iter().position(|field| field.name == column).unwrap();
            if column == "Details" {
                let mut details: Value = serde_json::from_str(rows[0][position].as_str().unwrap()).unwrap();
                details["analysis_id"] = json!(digest(b"foreign retained analysis"));
                rows[0][position] = json!(serde_json::to_string(&details).unwrap());
            } else {
                rows[0][position] = H::timestamp_wire("2020-01-01T12:02:00Z");
            }
            fixture.replies(vec![rows]);
            let error = fixture.reader().read_capture(&fixture.range, &[family], budget(), None).await.unwrap_err();
            assert_eq!(
                error.detail,
                Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
                "{column}"
            );
        }
    }
}
pub async fn declared_empty_gold_families_preserve_unavailable_output_coverage_and_do_not_query_dummy_rows<
    H: StoreEvidenceHarness,
>() {
    for unavailable in [false, true] {
        let (source, output) = crate::capture_fixtures::derived_diagnoses::empty_derived_diagnosis_output(unavailable);
        let records = output.into_records().collect::<Vec<_>>();
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.replies(vec![]);
        let captured = fixture.reader().read_capture(&fixture.range, &GOLD, budget(), None).await.unwrap();
        crate::capture_fixtures::derived_diagnoses::assert_derived_capture(&captured, &source, &records);
        for family in GOLD {
            assert_eq!(captured.captured_rows(family.stream()), Some(0));
        }
        assert_eq!(captured.metrics().queries, 2);
        assert_eq!(captured.metrics().pages, 0);
        let header = captured.derived_description().unwrap();
        assert_eq!(
            header.output_coverage.findings == culprit_model::derived_diagnosis::DerivedOutputCoverage::Evaluated,
            !unavailable
        );
        assert_eq!(
            header.output_coverage.changes == culprit_model::derived_diagnosis::DerivedOutputCoverage::Evaluated,
            !unavailable
        );
    }
}
