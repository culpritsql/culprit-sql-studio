//! A portable archive point exercises replay without a native provider, store or credential.
use super::{
    CollectedEvidenceMetrics, EvidenceCapture, EvidenceFamily, EvidenceGap, EvidenceGapReason, VerifiedEvidenceRecord,
    copies::ArchivedCopies,
};
use crate::analytical::{
    catalog::PhysicalCatalog,
    test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
};
use crate::original_projection::{
    context::{from_capture, verified_in},
    references::{from_record, ordered_stream, selected_record},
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
        native_payload_sha256: row.payload_sha256().unwrap().into(),
        row,
    };
    EvidenceCapture {
        range_id: manifest.range_id,
        capture_manifest_sha256: manifest.capture_manifest_sha256.into(),
        recovery_manifest_sha256: digest(b"recovery").into(),
        source: manifest.source,
        capture: manifest.capture,
        reference_coverage: manifest.reference_coverage,
        captured_rows: vec![(TelemetryStream::ResourceSamples, 1)],
        collected_from: manifest.collected_from,
        collected_until: manifest.collected_until,
        families: vec![EvidenceFamily::ResourceSamples],
        records: vec![record],
        copies: ArchivedCopies::default(),
        gaps: vec![],
        metrics: CollectedEvidenceMetrics {
            selected_rows: 1,
            returned_rows: 1,
            queries: 2,
            pages: 3,
            response_bytes: 97,
            expanded_bytes: 413,
            proof_bytes: 297,
            recovery_objects: 1,
            recovery_bytes: 647,
            root: None,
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
    assert_eq!(context.metrics, capture.metrics);
    assert_eq!(context.metrics.expanded_bytes, 413);
    assert_eq!(context.metrics.proof_bytes, 297);
    assert_eq!(context.read_gaps, capture.gaps);
    assert_eq!(context.selected_streams, vec![reference.stream]);
    assert!(context.records.is_empty());
    assert!(!capture.verified_original().unwrap().is_read_complete());
    assert!(selected_record(&capture, &reference).unwrap().is_none());
}

#[test]
fn an_exact_reference_requires_one_row_or_a_gap_for_that_position() {
    let mut capture = captured_point();
    let reference = from_record(&capture, &capture.records[0]).unwrap();
    capture.records.push(capture.records[0].clone());
    assert!(selected_record(&capture, &reference).is_err());
    capture.records.clear();
    assert!(selected_record(&capture, &reference).is_err());
    capture.gaps.push(EvidenceGap {
        stream: Some(reference.stream),
        batch_id: Some(reference.batch_id.clone()),
        row_ordinal: Some(2),
        reason: EvidenceGapReason::MissingRows,
    });
    assert!(selected_record(&capture, &reference).is_err());
    capture.gaps[0].row_ordinal = Some(1);
    assert!(selected_record(&capture, &reference).unwrap().is_none());
}

#[test]
fn a_replaced_scope_manifest_or_row_cannot_answer_a_retained_reference() {
    let mut capture = captured_point();
    let reference = from_record(&capture, &capture.records[0]).unwrap();
    let mut other = reference.clone();
    other.manifest_sha256 = digest(b"another manifest").into();
    assert!(selected_record(&capture, &other).is_err());
    let mut other = reference.clone();
    other.source_scope_id = digest(b"another scope");
    assert!(selected_record(&capture, &other).is_err());
    let mut other = reference.clone();
    other.row_ordinal = 1;
    assert!(selected_record(&capture, &other).is_err());
    let roster = Roster::new([], &[]).unwrap();
    assert!(verified_in(&capture, &roster).is_err());
    capture.records[0].native_payload_sha256 = digest(b"another row").into();
    assert!(selected_record(&capture, &reference).is_err());
}

#[test]
fn stream_projection_keeps_original_ordinals_and_requires_an_explicit_read_gap() {
    let mut capture = captured_point();
    let stream = TelemetryStream::ResourceSamples;
    let original = capture.verified_original().unwrap();
    assert!(ordered_stream(&original, TelemetryStream::OperationalSamples).is_err());
    assert_eq!(ordered_stream(&original, stream).unwrap()[0].1.row_ordinal(), 0);

    capture.captured_rows[0].1 = 3;
    capture.records[0].row_ordinal = 3;
    let original = capture.verified_original().unwrap();
    assert!(ordered_stream(&original, stream).is_err());
    capture.gaps.push(EvidenceGap {
        stream: Some(stream),
        batch_id: None,
        row_ordinal: None,
        reason: EvidenceGapReason::MissingRows,
    });
    let mut first = capture.records[0].clone();
    first.row_ordinal = 1;
    capture.records.push(first);
    let original = capture.verified_original().unwrap();
    let selected = ordered_stream(&original, stream).unwrap();
    assert_eq!(
        selected.iter().map(|(position, row)| (*position, row.row_ordinal())).collect::<Vec<_>>(),
        [(1, 0), (0, 2)]
    );
    capture.records[1].row_ordinal = 3;
    assert!(ordered_stream(&capture.verified_original().unwrap(), stream).is_err());
    capture.records[1].row_ordinal = 4;
    assert!(ordered_stream(&capture.verified_original().unwrap(), stream).is_err());
}

#[test]
fn replay_rejects_replaced_receipts_before_materializing_rows() {
    let mut capture = captured_point();
    let stream = TelemetryStream::ResourceSamples;
    let receipt = capture.records[0].clone();
    capture.records[0].native_payload_sha256 = digest(b"unrelated payload").into();
    let original = capture.verified_original().unwrap();
    assert!(ordered_stream(&original, stream).is_err());
    assert!(original.reference(0).is_err());
    capture.records[0] = receipt.clone();
    capture.records[0].batch_id = digest(b"unrelated batch");
    assert!(capture.verified_original().is_err());
    capture.records[0] = receipt;
    capture.records[0].row.capture.observation_id = "another-observation".into();
    assert!(capture.verified_original().is_err());
}
