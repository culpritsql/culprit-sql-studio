//! A portable archive point exercises replay without a native provider, store or credential.
use super::{
    EvidenceCapture, EvidenceFamily, EvidenceGap, EvidenceGapReason, EvidenceReadMetrics, VerifiedEvidenceRecord,
};
use crate::analytical::{
    catalog::PhysicalCatalog,
    test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
};
use crate::original_projection::{
    OriginalProjection,
    context::{from_capture, verified_in},
    references::{from_record, selected_record},
};
use culprit_model::{Roster, plan::digest};
use culprit_protocol::TelemetryStream;

fn captured_point() -> EvidenceCapture<FixtureDomain> {
    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    let fixture = FixtureRecovery::new("file:warehouse", &catalog).unwrap();
    let manifest = fixture.manifest;
    let row = fixture.row;
    let record = VerifiedEvidenceRecord {
        batch_id: row.batch_id.clone(),
        row_ordinal: 1,
        native_payload_sha256: row.payload_sha256().unwrap(),
        row,
    };
    EvidenceCapture {
        range_id: manifest.range_id,
        capture_manifest_sha256: manifest.capture_manifest_sha256,
        recovery_manifest_sha256: digest(b"recovery"),
        source: manifest.source,
        capture: manifest.capture,
        reference_coverage: manifest.reference_coverage,
        captured_rows: vec![(TelemetryStream::ResourceSamples, 1)],
        collected_from: manifest.collected_from,
        collected_until: manifest.collected_until,
        families: vec![EvidenceFamily::ResourceSamples],
        records: vec![record],
        gaps: vec![],
        metrics: EvidenceReadMetrics {
            selected_rows: 1,
            returned_rows: 1,
            queries: 2,
            pages: 3,
            response_bytes: 97,
            proof_bytes: 297,
            recovery_objects: 1,
            recovery_bytes: 647,
        },
    }
}

#[test]
fn retained_context_preserves_receipts_and_recovery_work_when_the_body_has_a_gap() {
    let mut capture = captured_point();
    let reference = from_record(&capture, &capture.records[0]).unwrap();
    let context = from_capture(&capture);
    assert_eq!(context.capture, reference.capture);
    assert_eq!(context.capture_manifest_sha256, reference.manifest_sha256);
    assert_eq!(context.recovery_manifest_sha256, capture.recovery_manifest_sha256);
    assert_eq!(context.records[0].row_ordinal, 1);
    assert_eq!(context.records[0].batch_id, reference.batch_id);
    assert_eq!(context.records[0].native_payload_sha256, reference.payload_sha256);
    assert_eq!(reference.row_ordinal, 0);
    assert_eq!(capture.verified_original().unwrap().reference(0).unwrap(), reference);
    assert_eq!(selected_record(&capture, &reference).unwrap().unwrap().row(), &context.records[0].row);
    capture.records.clear();
    capture.gaps.push(EvidenceGap {
        stream: Some(reference.stream),
        batch_id: Some(reference.batch_id.clone()),
        row_ordinal: Some(1),
        reason: EvidenceGapReason::MissingRows,
    });
    capture.metrics.returned_rows = 0;
    let context = from_capture(&capture);
    assert_eq!(context.metrics.selected_rows, 1);
    assert_eq!(context.metrics.returned_rows, 0);
    assert_eq!(context.metrics.recovery_objects, 1);
    assert_eq!(context.metrics.recovery_bytes, 647);
    assert_eq!(context.metrics.proof_bytes, 297);
    assert_eq!(context.read_gaps, capture.gaps);
    assert_eq!(context.selected_streams, vec![reference.stream]);
    assert!(context.records.is_empty());
    assert!(!capture.verified_original().unwrap().is_read_complete());
    assert!(selected_record(&capture, &reference).unwrap().is_none());
}

#[test]
fn a_replaced_scope_manifest_or_row_cannot_answer_a_retained_reference() {
    let mut capture = captured_point();
    let reference = from_record(&capture, &capture.records[0]).unwrap();
    let mut other = reference.clone();
    other.manifest_sha256 = digest(b"another manifest");
    assert!(selected_record(&capture, &other).is_err());
    let mut other = reference.clone();
    other.source_scope_id = digest(b"another scope");
    assert!(selected_record(&capture, &other).is_err());
    let mut other = reference.clone();
    other.row_ordinal = 1;
    assert!(selected_record(&capture, &other).is_err());
    let roster = Roster::new([], &[]).unwrap();
    assert!(verified_in(&capture, &roster).is_err());
    capture.records[0].native_payload_sha256 = digest(b"another row");
    assert!(selected_record(&capture, &reference).is_err());
}
