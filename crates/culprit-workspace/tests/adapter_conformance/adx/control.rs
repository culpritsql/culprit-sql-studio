use crate::adapter_conformance::adx::test_support::{Queries, Reply, returned};
use crate::capture_fixtures::Recovery;
use culprit_evidence::analytical::test_support::Blobs;
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::plan::digest;
use culprit_native_collector::collector::delivery::sink::TelemetrySink;
use culprit_native_collector::collector::delivery::sink::VerificationBudget;
use culprit_native_collector::collector::delivery::sink::verify;
use culprit_native_collector::collector::delivery::sink::{DeliveryAttempt, Publication};
use culprit_store_adx::catalog::SchemaCatalog;
use serde_json::{Value, json};
use std::sync::Arc;
use std::{collections::VecDeque, sync::Mutex};

#[tokio::test]
async fn data_readback_precedes_completion_and_publication_waits_for_exact_control_visibility() {
    let temp = tempfile::tempdir().unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    let recovery = Arc::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()));
    let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
    let blobs = Arc::new(Blobs::default());
    let query = Arc::new(Queries { replies: Mutex::new(VecDeque::new()), requests: Mutex::new(vec![]) });
    let sink = crate::adapter_conformance::adx::test_support::event_grid_sink(
        range.manifest().contract.clone(),
        recovery,
        blobs.clone(),
        query.clone(),
        temp.path(),
    )
    .unwrap();
    let attempt = DeliveryAttempt::new(1).unwrap();
    culprit_native_collector::collector::delivery::sink::dispatch_range(&sink, &range, &attempt).await.unwrap();
    let values = {
        let objects = blobs.objects.lock().unwrap();
        assert!(!objects.keys().any(|key| key.starts_with("ready/CulpritPublishedRangesV1/")));
        let row: Value =
            serde_json::from_slice(objects.iter().find(|(key, _)| key.starts_with("ready/")).unwrap().1).unwrap();
        returned(catalog.get(range.manifest().batches[0].stream).unwrap(), &row)
    };
    query.replies.lock().unwrap().extend([Reply::Audit(0), Reply::Rows(vec![values])]);
    let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
    let publication = sink.publish(&verified, &attempt).await.unwrap();
    // Repeating the same physical attempt requires identical immutable completion bytes.
    assert_eq!(sink.publish(&verified, &attempt).await.unwrap().manifest_digest, publication.manifest_digest);
    let values = {
        let objects = blobs.objects.lock().unwrap();
        let rows =
            objects.iter().filter(|(key, _)| key.starts_with("ready/CulpritPublishedRangesV1/")).collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        let row: Value = serde_json::from_slice(rows[0].1).unwrap();
        assert_eq!(row["ReceiptsSha256"], verified.receipts_digest());
        assert_eq!(row["RecoveryStoreId"], range.store_id());
        assert_eq!(serde_json::from_str::<Value>(row["Batches"].as_str().unwrap()).unwrap()[0]["rows"], 1);
        assert_eq!(
            serde_json::from_str::<Value>(row["SourceDescription"].as_str().unwrap()).unwrap()["continuity"],
            "unverified"
        );
        assert!(row["ReadMetrics"].is_null());
        returned(catalog.publication(), &row)
    };
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    assert!(!sink.publication_visible(&publication, &range).await.unwrap());
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![values.clone()]));
    assert!(sink.publication_visible(&publication, &range).await.unwrap());
    let mut wrong = values.clone();
    let digest_column =
        catalog.publication().columns().iter().position(|column| column.name == "ReceiptsSha256").unwrap();
    wrong[digest_column] = json!("a".repeat(64));
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![wrong]));
    assert!(sink.publication_visible(&publication, &range).await.is_err());
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![values.clone(), values]));
    assert!(sink.publication_visible(&publication, &range).await.is_err());
    query.replies.lock().unwrap().push_back(Reply::Failure);
    assert!(sink.publication_visible(&publication, &range).await.is_err());
    let forged = Publication { range_id: publication.range_id, manifest_digest: "a".repeat(64) };
    assert!(sink.publication_visible(&forged, &range).await.is_err());
}
#[tokio::test]
async fn an_empty_successful_capture_has_explicit_coverage_and_no_empty_data_blob() {
    let temp = tempfile::tempdir().unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    let mut recovery = crate::adapter_conformance::sample_recovery("adx:test", catalog.digest());
    // The source description still declares the requested native sample interval and observed retention.
    // A successful empty batch must remain different from an unavailable source or a failed read.
    clear_samples(&mut recovery);
    let recovery = Arc::new(recovery);
    let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
    let blobs = Arc::new(Blobs::default());
    let query =
        Arc::new(Queries { replies: Mutex::new(VecDeque::from([Reply::Audit(0)])), requests: Mutex::new(vec![]) });
    let sink = crate::adapter_conformance::adx::test_support::event_grid_sink(
        range.manifest().contract.clone(),
        recovery,
        blobs.clone(),
        query.clone(),
        temp.path(),
    )
    .unwrap();
    let attempt = DeliveryAttempt::new(1).unwrap();
    culprit_native_collector::collector::delivery::sink::dispatch_range(&sink, &range, &attempt).await.unwrap();
    assert!(blobs.objects.lock().unwrap().is_empty());
    let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
    let publication = sink.publish(&verified, &attempt).await.unwrap();
    let values = {
        let objects = blobs.objects.lock().unwrap();
        assert_eq!(objects.len(), 1);
        let row: Value = serde_json::from_slice(objects.values().next().unwrap()).unwrap();
        let batches: Value = serde_json::from_str(row["Batches"].as_str().unwrap()).unwrap();
        assert_eq!(batches[0]["rows"], 0);
        assert_eq!(batches[0]["native_sha256"], digest(b""));
        returned(catalog.publication(), &row)
    };
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![values]));
    assert!(sink.publication_visible(&publication, &range).await.unwrap());
}

#[tokio::test]
async fn shared_resource_publication_retains_coverage_but_keeps_native_identity_in_private_recovery() {
    use crate::common::collector::shared_resource;
    use culprit_model::identity::SharedResourceKind;
    for kind in
        [SharedResourceKind::Instance, SharedResourceKind::Pool, SharedResourceKind::Cluster, SharedResourceKind::Node]
    {
        let temp = tempfile::tempdir().unwrap();
        let catalog = SchemaCatalog::new().unwrap();
        let (source, record) = shared_resource(kind, "private-namespace-canary");
        let mut recovery = Recovery::capture("adx:test", catalog.digest(), source, vec![record], 2);
        clear_samples(&mut recovery);
        let recovery = Arc::new(recovery);
        let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
        let blobs = Arc::new(Blobs::default());
        let query =
            Arc::new(Queries { replies: Mutex::new(VecDeque::from([Reply::Audit(0)])), requests: Mutex::new(vec![]) });
        let sink = crate::adapter_conformance::adx::test_support::event_grid_sink(
            range.manifest().contract.clone(),
            recovery,
            blobs.clone(),
            query.clone(),
            temp.path(),
        )
        .unwrap();
        let verified = verify(&sink, &range, VerificationBudget::default()).await.unwrap();
        let publication = sink.publish(&verified, &DeliveryAttempt::new(1).unwrap()).await.unwrap();
        let values = {
            let objects = blobs.objects.lock().unwrap();
            let bytes = objects.values().next().unwrap();
            assert!(!String::from_utf8_lossy(bytes).contains("private-namespace-canary"));
            let row: Value = serde_json::from_slice(bytes).unwrap();
            assert_eq!(row["ResourceKind"], serde_json::to_value(kind).unwrap());
            let coverage: Value = serde_json::from_str(row["SourceDescription"].as_str().unwrap()).unwrap();
            assert!(coverage.get("target").is_none());
            assert_eq!(coverage["observation"]["kind"], "retained-samples");
            assert_eq!(
                coverage["observation"]["data"],
                serde_json::to_value(range.manifest().source.observation.sample_history().unwrap()).unwrap()
            );
            returned(catalog.publication(), &row)
        };
        query.replies.lock().unwrap().push_back(Reply::Rows(vec![values]));
        assert!(sink.publication_visible(&publication, &range).await.unwrap());
    }
}
#[test]
fn destination_and_schema_identity_are_checked_before_opening_scratch_or_dispatching_anything() {
    let temp = tempfile::tempdir().unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    let recovery = Arc::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()));
    let blobs = Arc::new(Blobs::default());
    let query = Arc::new(Queries { replies: Mutex::new(VecDeque::new()), requests: Mutex::new(vec![]) });
    let contract = culprit_evidence::delivery::contract::Contract::new(
        "pipeline".into(),
        "shard-0".into(),
        "adx:other".into(),
        catalog.digest().into(),
    )
    .unwrap();
    let scratch = temp.path().join("not-created");
    assert!(
        crate::adapter_conformance::adx::test_support::event_grid_sink(
            contract,
            recovery,
            blobs.clone(),
            query.clone(),
            &scratch
        )
        .is_err()
    );
    assert!(!scratch.exists());
    assert!(blobs.objects.lock().unwrap().is_empty());
    assert!(query.requests.lock().unwrap().is_empty());
}

fn clear_samples(recovery: &mut Recovery) {
    use culprit_core::telemetry::SourceObservation;
    use culprit_protocol::SampleHistoryHeader;
    let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), .. } =
        &mut recovery.manifest.source.observation
    else {
        panic!("expected retained sample history")
    };
    history.expected_samples = 0;
    recovery.clear_batches();
}
