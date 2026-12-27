use super::*;
use crate::{
    analytical::{
        evidence::{
            EvidenceFamily, EvidenceReadBudget,
            test_support::{captured, committed},
        },
        test_support::{FixtureDomain, delivered::DeliveredRows},
    },
    original_projection::references::from_record,
};
use culprit_model::plan::digest;
use serde_json::json;

#[tokio::test]
async fn recovery_fills_only_missing_public_copies_and_never_uses_another_rows_receipt() {
    let store = captured(1, 2);
    let range = committed(&store).await;
    let mut archive = DeliveredRows::new(&store.manifest.contract);
    archive.add(&range, &store).await;
    // The second row loses its public copy. The first is still readable without opening its original.
    archive.replace_value(&store.manifest.batches[0], 1, "SampleAt", json!("2024-01-01T10:00:01.000567Z"));
    let budget = EvidenceReadBudget { recovery_payloads: Some(Default::default()), ..Default::default() };
    let capture = archive
        .into_reader()
        .read_capture(&range, &[EvidenceFamily::ResourceSamples], budget, Some(&store))
        .await
        .unwrap();

    assert!(capture.gaps().is_empty());
    assert_eq!(capture.records().len(), 2);
    assert_eq!(capture.metrics().recovery_objects, 1);
    assert_eq!(capture.copies.0.len(), 2);
    for record in capture.records() {
        let original = from_record(&capture, record).unwrap();
        let public = FixtureDomain::public_copy(&record.row().record).unwrap().unwrap();
        assert_eq!(capture.public_copy(&original).unwrap(), Some(&public));
        assert_eq!(capture.public_copy(&original.without_digests()).unwrap(), Some(&public));

        let foreign = DiagnosticEvidenceRef { batch_id: digest(b"another batch"), ..original.clone() };
        assert!(capture.public_copy(&foreign).unwrap().is_none());
        let stale = DiagnosticEvidenceRef { payload_sha256: digest(b"an older payload").into(), ..original };
        assert_eq!(capture.public_copy(&stale).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
    }
}
