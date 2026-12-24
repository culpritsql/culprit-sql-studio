//! Scripted ADX query transport. Rows and publication use the real physical encoder, schema and readback.

use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;

use std::{collections::BTreeMap, sync::atomic::Ordering};

use culprit_core::evidence::EvidenceCapture;
use culprit_evidence::analytical::{RowProjection, indexes::IndexKey};
use culprit_evidence::original_projection::state::CapturedRows;

use super::*;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
const OPERATIONS: TelemetryStream = TelemetryStream::OperationalSamples;
const PUBLICATION_TABLE: &str = "CulpritPublishedRangesV1";
const OPERATIONAL_TABLE: &str = "CulpritOperationalV1";
const WIRE_BYTES: u32 = 128 * 1024;

fn one_row_budget() -> EvidenceReadBudget {
    EvidenceReadBudget { page_rows: 1, page_bytes: WIRE_BYTES, max_bytes: u64::from(WIRE_BYTES), ..budget() }
}

async fn read(fixture: &Fixture, reader: EvidenceReader, budget: EvidenceReadBudget) -> Result<EvidenceCapture> {
    let objects = fixture.recovery.object_reads.load(Ordering::SeqCst);
    // Only the ADX query transport is connected. Even if a native body were absent, no recovery reader is supplied.
    let result = reader.read_capture(&fixture.range, FAMILY, budget, None).await;
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), objects);
    assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    result
}

async fn active_fixture() -> Fixture {
    let (source, rows) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(
        crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase::Active,
    );
    Fixture::new(source, rows).await
}

fn column(schema: &dyn RowProjection, name: &str) -> usize {
    schema.columns().iter().position(|column| column.name == name).unwrap()
}

fn proof_bytes(fixture: &Fixture) -> u64 {
    let [batch] = fixture.range.manifest().batches.as_slice() else { panic!("one operational batch") };
    IndexKey::for_batch(&fixture.range, &batch.batch_id, fixture.catalog.get(OPERATIONS).unwrap().digest())
        .unwrap()
        .encoded_bytes() as u64
}

fn assert_requests_consumed(fixture: &Fixture, expected: usize) {
    assert_eq!(fixture.query.requests.lock().unwrap().len(), expected);
    assert!(fixture.query.replies.lock().unwrap().is_empty());
}

fn assert_integrity(error: culprit_model::error::Error) {
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn suspect_page_states_return_the_admitted_original_through_adx() {
    for case in crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase::ALL {
        let (source, rows) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
        let fixture = Fixture::new(source, rows).await;
        assert_eq!(fixture.rows.len(), fixture.range.manifest().batches[0].rows.len());
        let points = fixture.rows.len();
        let proofs = if points == 0 { 0 } else { proof_bytes(&fixture) };
        let budget = EvidenceReadBudget {
            max_rows: 1,
            max_queries: 2 + points as u32,
            max_proof_bytes: proofs.max(1),
            ..one_row_budget()
        };
        fixture.reply_families(FAMILY, 1);
        let capture = read(&fixture, fixture.reader(), budget).await.unwrap();
        let original = crate::capture_fixtures::suspect_pages::verify_readback(case, &capture, &fixture.range);
        let replay = CapturedRows::<culprit_core::Observation>::reconstruct(&original).unwrap().into_read();
        assert_eq!(replay.observations.len(), points, "{case:?}");
        assert_eq!(
            replay.source_coverage("suspect_pages"),
            Some(&capture.source().observation.snapshot().unwrap().sources[0])
        );
        assert_eq!(replay.captured_references().unwrap().len(), points);
        assert!(replay.read_complete, "{case:?}");
        let section = culprit_core::retained_synthesis::collected_resources::labelled_section_in(
            &capture,
            &culprit_portable_roster::builtin_roster(),
            culprit_mssql_portable::capture::LabelledSection::SuspectPages,
        )
        .unwrap()
        .report;
        case.assert_public_section(&serde_json::to_value(section).unwrap(), true);
        assert_eq!(capture.metrics().proof_bytes, proofs);
        assert_eq!(capture.metrics().pages, points as u32);
        assert_eq!(capture.metrics().selected_rows, points as u32);
        assert_eq!(capture.metrics().returned_rows, points as u32);

        assert_requests_consumed(&fixture, 2 + points);
        assert_physical_contract(&fixture, &capture);
    }
}

fn assert_physical_contract(fixture: &Fixture, capture: &EvidenceCapture) {
    let requests = fixture.query.requests.lock().unwrap();
    let range = fixture.range.manifest();
    let [batch] = range.batches.as_slice() else { panic!("one operational batch") };
    let publication = fixture.catalog.publication();
    let operational = fixture.catalog.get(OPERATIONS).unwrap();
    assert_eq!(publication.table(), PUBLICATION_TABLE);
    assert_eq!(operational.table(), OPERATIONAL_TABLE);
    assert!(requests[0].text.contains(PUBLICATION_TABLE));
    assert_eq!(requests[0].columns, publication.verification_columns());
    assert_eq!(requests[0].parameters, BTreeMap::from([("pRange".into(), json!(range.range_id))]));
    let published = publication.logical_values(&fixture.publication).unwrap();
    assert_eq!(published["Engine"], "mssql");
    assert_eq!(published["Dataset"], "mssql.suspect-pages");
    assert_eq!(published["SourceName"], "suspect-page-history-state");
    assert_eq!(published["ManifestSha256"], fixture.range.manifest_digest());
    assert_eq!(published["SchemaDigest"], fixture.catalog.digest());
    assert_eq!(published["ReceiptsSha256"], range.receipts_digest().unwrap());

    assert!(requests[1].text.contains(&format!(
        r#"LandingTable == "{OPERATIONAL_TABLE}" and BatchId == "{}", {}"#,
        batch.batch_id,
        batch.rows.len()
    )));
    assert!(requests[1].text.contains("InvalidRows=countif("));
    assert_eq!(requests[1].parameters, requests[0].parameters);
    assert_eq!(requests[1].row_limit, 1);

    // Every request gets only the remaining whole-operation wire budget.
    let publication_bytes = serde_json::to_vec(&[&fixture.publication]).unwrap().len();
    let audit_bytes = serde_json::to_vec(&[[0]]).unwrap().len();
    let response_bytes = publication_bytes + audit_bytes;
    assert_eq!(requests[0].byte_limit, WIRE_BYTES as usize);
    assert_eq!(requests[1].byte_limit, WIRE_BYTES as usize - publication_bytes);
    if let [point] = fixture.rows.as_slice() {
        let page = &requests[2];
        assert_eq!(page.byte_limit, WIRE_BYTES as usize - response_bytes);
        assert_eq!(
            page.parameters,
            BTreeMap::from([
                ("pRange".into(), json!(range.range_id)),
                ("pBatch".into(), json!(batch.batch_id)),
                ("pAfter".into(), json!(0)),
                ("pUntil".into(), json!(1)),
            ]),
        );
        assert!(page.text.contains(OPERATIONAL_TABLE));
        assert!(page.text.contains("where RangeId == pRange and BatchId == pBatch"));
        assert!(page.text.contains("where RowOrdinal > pAfter and RowOrdinal <= pUntil"));
        assert_eq!(page.row_limit, 2, "one ordinal plus a conflict sentinel");
        let row = operational.logical_values(point).unwrap();
        assert_eq!(row["Engine"], "mssql");
        assert_eq!(row["Dataset"], "mssql.suspect-pages");
        assert_eq!(row["NativeSource"], "suspect_pages");
        assert_eq!(row["FactKind"], "declared-sample");
        assert_eq!(row["FormatVersion"], json!(culprit_protocol::EXPORT_FORMAT_VERSION));
        assert_eq!(row["RepresentationVersion"], json!(culprit_protocol::REPRESENTATION_VERSION));
        assert_eq!(row["RowOrdinal"], json!(1));
        assert_eq!(row["NativePayloadDigest"], batch.rows[0].payload_digest);
        let TelemetryRecord::Operational(record) = &capture.records()[0].row().record else {
            panic!("operational point")
        };
        assert_eq!(row["FactKey"], record.key);
        assert_eq!(
            capture.metrics().response_bytes,
            (response_bytes + serde_json::to_vec(&[point]).unwrap().len()) as u64
        );
    } else {
        assert!(fixture.rows.is_empty(), "the native history is a singleton aggregate");
        assert_eq!(capture.metrics().response_bytes, response_bytes as u64);
    }
}

#[tokio::test]
async fn suspect_pages_with_an_unrecognized_preparation_header_refuses_before_adx_query() {
    let fixture = active_fixture().await;
    let (source, rows) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(
        crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase::Active,
    );
    let recovery = Recovery::capture("adx:test", &"1".repeat(64), source, rows, 50_000);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let error = fixture.reader().read_capture(&range, FAMILY, one_row_budget(), None).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
    assert_requests_consumed(&fixture, 0);
    assert_eq!(recovery.object_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn suspect_pages_prepared_row_refuses_an_unsupported_header_before_native_details() {
    let fixture = active_fixture().await;
    let [point] = fixture.rows.as_slice() else { panic!("one encoded point") };
    let schema = fixture.catalog.get(OPERATIONS).unwrap();
    let values = schema.logical_values(point).unwrap();
    let [batch] = fixture.range.manifest().batches.as_slice() else { panic!("one operational batch") };
    for (column, old) in [("FormatVersion", 93), ("RepresentationVersion", 5)] {
        let mut obsolete = values.clone();
        obsolete.insert(column.into(), json!(old));
        obsolete.insert("Details".into(), json!({}));
        let error = decode_fixture_record(&fixture.range, OPERATIONS, &obsolete, &batch.rows[0])
            .err()
            .expect("an unsupported header must refuse before interpreting details");
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
    }
}

#[tokio::test]
async fn suspect_page_proof_budget_and_audit_refuse_before_fetching_rows() {
    let fixture = active_fixture().await;
    fixture.replies(vec![]);
    let error = read(
        &fixture,
        fixture.reader(),
        EvidenceReadBudget { max_proof_bytes: proof_bytes(&fixture) - 1, ..one_row_budget() },
    )
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_requests_consumed(&fixture, 2);

    let fixture = active_fixture().await;
    fixture.query.replies.lock().unwrap().extend([Reply::Rows(vec![fixture.publication.clone()]), Reply::Audit(1)]);
    assert_integrity(read(&fixture, fixture.reader(), one_row_budget()).await.unwrap_err());
    assert_requests_consumed(&fixture, 2);
}

#[tokio::test]
async fn manifest_row_budget_refuses_an_operational_range_without_querying() {
    // A valid suspect-pages capture has at most one row, and one is the smallest admissible read budget.
    // The wider operational fixture trips the manifest gate on the same physical family, without corrupting a header.
    let (source, rows) = crate::common::native_counter_sets();
    let fixture = Fixture::new(source, rows).await;
    assert_eq!(fixture.rows.len(), 2);
    let error =
        read(&fixture, fixture.reader(), EvidenceReadBudget { max_rows: 1, ..one_row_budget() }).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_requests_consumed(&fixture, 0);

    fixture.reply_families(FAMILY, 1);
    let capture =
        read(&fixture, fixture.reader(), EvidenceReadBudget { max_rows: 2, ..one_row_budget() }).await.unwrap();
    assert!(capture.is_read_complete());
    assert_eq!(capture.records().iter().map(VerifiedEvidenceRecord::row_ordinal).collect::<Vec<_>>(), [1, 2]);
    assert_requests_consumed(&fixture, 4);
    let requests = fixture.query.requests.lock().unwrap();
    for (after, request) in requests[2..].iter().enumerate() {
        assert_eq!(request.parameters["pAfter"], json!(after));
        assert_eq!(request.parameters["pUntil"], json!(after + 1));
    }
}

#[tokio::test]
async fn suspect_page_publication_must_keep_its_scope_dataset_and_receipt() {
    for (name, value) in [
        ("SourceId", json!("a".repeat(64))),
        ("Dataset", json!("mssql.database-performance-counters")),
        ("ReceiptsSha256", json!("b".repeat(64))),
    ] {
        let fixture = active_fixture().await;
        let mut publication = fixture.publication.clone();
        let index = column(fixture.catalog.publication(), name);
        assert_ne!(publication[index], value, "{name}");
        publication[index] = value;
        fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![publication]));
        assert_integrity(read(&fixture, fixture.reader(), one_row_budget()).await.unwrap_err());
        assert_requests_consumed(&fixture, 1);
    }
}

#[tokio::test]
async fn suspect_page_fact_tags_and_conflicting_ordinals_fail_integrity() {
    let fixture = active_fixture().await;
    let [original] = fixture.rows.as_slice() else { panic!("one operational row") };
    let schema = fixture.catalog.get(OPERATIONS).unwrap();
    let mut wrong_tag = original.clone();
    wrong_tag[column(schema, "FactKind")] = json!("mssql:page-wait");
    fixture.replies(vec![vec![wrong_tag]]);
    assert_integrity(read(&fixture, fixture.reader(), one_row_budget()).await.unwrap_err());
    assert_requests_consumed(&fixture, 3);

    for original_first in [true, false] {
        let fixture = active_fixture().await;
        let [original] = fixture.rows.as_slice() else { panic!("one operational row") };
        let details = column(fixture.catalog.get(OPERATIONS).unwrap(), "Details");
        let mut changed = original.clone();
        let mut body: Value = serde_json::from_str(changed[details].as_str().unwrap()).unwrap();
        body["sample"]["row"]["retained_rows"] = json!("5");
        changed[details] = json!(serde_json::to_string(&body).unwrap());
        let mut variants = vec![original.clone(), changed];
        if !original_first {
            variants.reverse();
        }
        fixture.replies(vec![variants]);
        assert_integrity(read(&fixture, fixture.reader(), one_row_budget()).await.unwrap_err());
        assert_requests_consumed(&fixture, 3);
    }
}

#[tokio::test]
async fn missing_suspect_page_receipts_and_rows_never_establish_a_measured_zero() {
    for (reason, queries) in [
        (EvidenceGapReason::NotPublished, 1),
        (EvidenceGapReason::ProjectionProofUnavailable, 2),
        (EvidenceGapReason::MissingRows, 3),
    ] {
        let fixture = active_fixture().await;
        let reader = match reason {
            EvidenceGapReason::NotPublished => {
                fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
                fixture.reader()
            }
            EvidenceGapReason::ProjectionProofUnavailable => {
                fixture.replies(vec![]);
                culprit_store_adx::evidence::new(
                    fixture.query.clone(),
                    Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))),
                )
                .unwrap()
            }
            EvidenceGapReason::MissingRows => {
                fixture.replies(vec![vec![]]);
                fixture.reader()
            }
            _ => unreachable!(),
        };
        let capture = read(&fixture, reader, one_row_budget()).await.unwrap();
        assert_eq!(capture.captured_rows(OPERATIONS), Some(1), "{reason:?}");
        assert!(capture.records().is_empty(), "{reason:?}");
        assert!(!capture.is_read_complete(), "{reason:?}");
        let [gap] = capture.gaps() else { panic!("one readback gap") };
        assert_eq!(gap.reason, reason);
        assert_eq!(gap.row_ordinal, (reason == EvidenceGapReason::MissingRows).then_some(1));
        assert_eq!(capture.metrics().queries, queries as u32);
        assert_eq!(capture.metrics().recovery_objects, 0);
        if reason != EvidenceGapReason::NotPublished {
            let original = capture.verified_original().unwrap();
            let operational = CapturedRows::<culprit_core::Observation>::reconstruct(&original).unwrap().into_read();
            assert!(operational.observations.is_empty());
            assert!(!operational.read_complete);
            assert!(operational.captured_references().unwrap().is_empty());
            assert_eq!(operational.source_coverage("suspect_pages").unwrap().records, 1);
            let section = culprit_core::retained_synthesis::collected_resources::labelled_section_in(
                &capture,
                &culprit_portable_roster::builtin_roster(),
                culprit_mssql_portable::capture::LabelledSection::SuspectPages,
            )
            .unwrap()
            .report;
            crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase::Active
                .assert_public_section(&serde_json::to_value(section).unwrap(), false);
        }
        assert_requests_consumed(&fixture, queries);
    }
}
