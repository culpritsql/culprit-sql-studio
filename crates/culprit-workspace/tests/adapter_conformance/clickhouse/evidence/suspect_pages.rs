use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_model::plan::digest;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_mssql::suspect_pages;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;

pub(in super::super) mod assertions;
use assertions::{Case, FAMILY, STREAM, assert_readback, budget, evidence};

#[tokio::test]
async fn suspect_pages_page_one_replays_only_the_committed_range_and_ordinal() {
    for case in Case::ALL {
        let (source, records) = evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
        let capture = replay(&fixture, &fixture.reader).await.unwrap();
        assert_readback(case, &capture, &source, &records, &fixture.range, &fixture.catalog);
        let selected = culprit_core::retained_synthesis::collected_resources::labelled_section_in(
            &capture,
            &culprit_portable_roster::builtin_roster(),
            culprit_mssql_portable::capture::LabelledSection::SuspectPages,
        )
        .unwrap();
        assert_eq!(selected.context.source, source);
        let expected_clock = (!records.is_empty()).then_some(assertions::ACQUIRED_AT);
        assert_eq!(selected.report.value("observed_at").map(|cell| cell.shown()).as_deref(), expected_clock);

        let requests = fixture.query.requests.lock().unwrap();
        let manifest = fixture.range.manifest();
        assert_eq!(requests.len(), 2 + records.len());
        assert!(requests[0].text.contains("CulpritPublishedRangesV1"));
        assert!(requests[1].text.contains("InvalidRows"));
        for request in requests.iter() {
            assert_eq!(request.parameters["range"], manifest.range_id);
        }
        let schema = fixture.catalog.publication();
        assert_eq!(fixture.publication[column(schema, "ManifestSha256")], json!(fixture.range.manifest_digest()));
        assert_eq!(fixture.publication[column(schema, "SchemaDigest")], json!(fixture.catalog.digest()));
        assert_eq!(fixture.publication[column(schema, "ReceiptsSha256")], json!(manifest.receipts_digest().unwrap()));
        if let Some(request) = requests.get(2) {
            assert!(request.text.contains("SELECT DISTINCT"));
            assert!(request.text.contains("CulpritOperationalV1"));
            assert_eq!(request.parameters["batch"], capture.records()[0].batch_id());
            assert_eq!(request.parameters["after"], "0");
            assert_eq!(request.parameters["until"], "1");
            assert_eq!(request.row_limit, 2);
            let schema = fixture.catalog.get(STREAM).unwrap();
            let row = &fixture.rows[0];
            assert_eq!(row[column(schema, "FactKind")], json!("declared-sample"));
            assert_eq!(row[column(schema, "NativeSource")], json!("suspect_pages"));
            let projected = schema.logical_values(row).unwrap();
            assert_eq!(projected["FormatVersion"], json!(culprit_protocol::EXPORT_FORMAT_VERSION));
            assert_eq!(projected["RepresentationVersion"], json!(culprit_protocol::REPRESENTATION_VERSION));
            assert_eq!(row[column(schema, "RangeId")], json!(manifest.range_id));
            assert_eq!(row[column(schema, "Dataset")], json!("mssql.suspect-pages"));
            assert_eq!(row[column(schema, "NativePayloadDigest")], json!(capture.records()[0].native_payload_sha256()));
        }
    }
}

#[tokio::test]
async fn suspect_pages_with_an_unrecognized_preparation_header_refuses_before_clickhouse_query() {
    let fixture = active_fixture().await;
    let (source, rows) = evidence(Case::Active);
    let recovery = Recovery::capture("clickhouse:test", &"1".repeat(64), source, rows, 140_000);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let error = fixture.reader.read_capture(&range, FAMILY, budget(), None).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
    assert!(fixture.query.requests.lock().unwrap().is_empty());
    assert_eq!(recovery.object_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn suspect_pages_rejects_forged_details_under_original_custody() {
    let fixture = active_fixture().await;
    for (field, forged) in [
        ("/sample/row/retained_rows", json!("9007199254740994")),
        ("/sample/row/native_database_id", json!(8)),
        ("/sample/observed_at", json!("2020-01-01T12:00:00.500000002Z")),
    ] {
        let original = fixture.rows[0].clone();
        let details_column = column(fixture.catalog.get(STREAM).unwrap(), "Details");
        let mut details: Value = serde_json::from_str(original[details_column].as_str().unwrap()).unwrap();
        let value = details.pointer_mut(field).unwrap();
        assert_ne!(*value, forged);
        *value = forged;
        let mut changed = original.clone();
        changed[details_column] = json!(serde_json::to_string(&details).unwrap());

        for rows in [vec![changed.clone()], vec![original.clone(), changed.clone()], vec![changed, original]] {
            fixture.replies(vec![rows]);
            assert_integrity(replay(&fixture, &fixture.reader).await);
        }
    }
}

#[tokio::test]
async fn suspect_pages_rejects_foreign_scope_tag_and_out_of_range_ordinal() {
    let fixture = active_fixture().await;
    let schema = fixture.catalog.get(STREAM).unwrap();
    for (name, value) in [
        ("MeasurementScope", json!("server")),
        ("NativeSource", json!("another-source")),
        ("SourceId", json!(digest(b"foreign-suspect-pages-scope"))),
        ("FactKind", json!("mssql:native-failures")),
        ("RowOrdinal", json!(0)),
        ("RowOrdinal", json!(2)),
    ] {
        let mut row = fixture.rows[0].clone();
        let column = column(schema, name);
        assert_ne!(row[column], value);
        row[column] = value;
        fixture.replies(vec![vec![row]]);
        assert_integrity(replay(&fixture, &fixture.reader).await);
    }

    // A row outside the requested page still fails the range membership audit.
    fixture.query.replies.lock().unwrap().extend([vec![fixture.publication.clone()], vec![vec![json!(1)]]]);
    assert_integrity(replay(&fixture, &fixture.reader).await);
}

#[tokio::test]
async fn suspect_pages_missing_custody_does_not_create_a_zero_point() {
    let fixture = active_fixture().await;
    let batch = fixture.range.manifest().batches.iter().find(|batch| batch.stream == STREAM).unwrap();

    fixture.query.replies.lock().unwrap().push_back(vec![]);
    let unpublished = replay(&fixture, &fixture.reader).await.unwrap();
    assert_gap(&unpublished, EvidenceGapReason::NotPublished, None, None, None, 1);

    let mut publication = fixture.publication.clone();
    publication[column(fixture.catalog.publication(), "ReceiptsSha256")] = json!(digest(b"uncommitted-receipts"));
    fixture.query.replies.lock().unwrap().push_back(vec![publication]);
    assert_integrity(replay(&fixture, &fixture.reader).await);

    let reader = culprit_store_clickhouse::evidence::new(
        fixture.query.clone(),
        Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))),
    )
    .unwrap();
    fixture.replies(vec![]);
    let missing_proof = replay(&fixture, &reader).await.unwrap();
    assert_gap(
        &missing_proof,
        EvidenceGapReason::ProjectionProofUnavailable,
        Some(STREAM),
        Some(&batch.batch_id),
        None,
        2,
    );

    fixture.replies(vec![vec![]]);
    let missing_row = replay(&fixture, &fixture.reader).await.unwrap();
    assert_gap(&missing_row, EvidenceGapReason::MissingRows, Some(STREAM), Some(&batch.batch_id), Some(1), 3);
}

async fn active_fixture() -> Fixture {
    let (source, records) = evidence(Case::Active);
    Fixture::new(source, records).await
}

async fn replay(fixture: &Fixture, reader: &EvidenceReader) -> Result<EvidenceCapture> {
    let opens = fixture.recovery.object_reads.load(Ordering::SeqCst);
    let result = reader.read_capture(&fixture.range, FAMILY, budget(), None).await;
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opens);
    assert!(fixture.query.replies.lock().unwrap().is_empty());
    result
}

fn column(schema: &Schema, name: &str) -> usize {
    schema.columns().iter().position(|column| column.name == name).unwrap()
}

fn assert_integrity(result: Result<EvidenceCapture>) {
    assert_eq!(
        result.unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))
    );
}

fn assert_gap(
    capture: &EvidenceCapture,
    reason: EvidenceGapReason,
    stream: Option<TelemetryStream>,
    batch: Option<&str>,
    ordinal: Option<u32>,
    queries: u32,
) {
    assert!(!capture.is_read_complete());
    assert_eq!(capture.gaps().len(), 1);
    let gap = &capture.gaps()[0];
    assert_eq!(gap.reason, reason);
    assert_eq!(gap.stream, stream);
    assert_eq!(gap.batch_id.as_deref(), batch);
    assert_eq!(gap.row_ordinal, ordinal);
    assert_eq!(capture.metrics().queries, queries);
    assert_eq!(capture.captured_rows(STREAM), Some(1));
    assert!(capture.records().is_empty());
    let read = suspect_pages::read_rows(capture.source(), &[], capture.is_read_complete()).unwrap();
    assert!(!read.read_complete);
    assert!(read.rows.is_empty());
}
