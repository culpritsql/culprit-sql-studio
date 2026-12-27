use super::*;
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::{
    context, page_wait, reader, successful_replies,
};
use culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::replies as test_replies;
use culprit_mssql_knowledge::request_work::page_waits::writers::{
    NativeWriterObservation, PageWaitWriterRequest, WriterLookup,
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{
    CollectionStop, DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
};

pub(super) fn wire_size(observation: &NativeWriterObservation, limit: usize) -> culprit_model::Result<usize> {
    let bytes = format!("{observation:?}").len();
    if bytes > limit { Err(CollectionStop::ByteLimit.error()) } else { Ok(bytes) }
}

async fn native_writer_lookup() -> WriterLookup {
    let mut probe = Reader::new(
        reader(successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")])),
        PagePopulation::Database,
    );
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    writer_lookup(&captured)
}

pub(super) fn writer_lookup(captured: &PagePopulationRead) -> WriterLookup {
    let page = &captured.snapshot.observations[0];
    let mut candidate_key = page.request.key.clone();
    candidate_key.session.id = "43".into();
    let capture = CaptureIdentity {
        observation_id: "original-activity".into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-native-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let parent = DiagnosticEvidenceRef {
        origin: Default::default(),
        capture,
        manifest_sha256: digest(b"original-activity-manifest").into(),
        source_scope_id: digest(b"original-activity-scope"),
        stream: TelemetryStream::ActivityObservations,
        batch_id: batch_id("original-activity", TelemetryStream::ActivityObservations).unwrap(),
        row_ordinal: 1,
        native_key: NativeRecordIdentity::Activity(candidate_key.clone()),
        record_id: digest(b"original-candidate").into(),
        payload_sha256: digest(b"original-candidate-payload").into(),
        representation_version: REPRESENTATION_VERSION,
    };
    WriterLookup {
        waiter: wait_lookup(captured),
        address: page.observed_address.unwrap(),
        target: page.target.clone().unwrap(),
        key: digest(page.key().unwrap().as_bytes()),
        candidates: vec![PageWaitWriterRequest {
            parent,
            key: candidate_key,
            statement_identity: page.request.statement_identity.clone().unwrap(),
        }],
    }
}

#[tokio::test]
async fn writer_source_is_lazy_and_catalog_envelope_preserves_each_stricter_caller_limit() {
    let lookup = native_writer_lookup().await;
    let requested = CollectionBudget {
        max_queries: 2,
        max_sql_bytes: 2048,
        max_plan_bytes: 1024,
        statement_timeout_ms: 40,
        total_timeout_ms: 80,
        ..Default::default()
    };
    let bounded = bounded("mssql.focused-page-wait-writers", &requested);
    assert_eq!(bounded.max_snapshot_rows, 1);
    assert_eq!(bounded.page_rows, 1);
    assert_eq!(bounded.max_queries, 2);
    assert_eq!(bounded.max_sql_bytes, 2048);
    assert_eq!(bounded.max_plan_bytes, 1024);
    assert_eq!(bounded.statement_timeout_ms, 40);
    assert_eq!(bounded.total_timeout_ms, 80);
    let request = WriterRequest { lookup, wire_size };
    let source = opened("mssql.focused-page-wait-writers", request, &bounded).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn writer_source_captures_one_partial_aggregate_and_verifies_the_same_owner_before_close() {
    let lookup = native_writer_lookup().await;
    let mut replies = test_replies();
    replies.push(Ok(vec![context()]));
    let mut source = Reader::new(reader(replies), WriterRequest { lookup, wire_size });
    let captured = source.observe().await.unwrap();
    assert_eq!(source.query_count(), 17);
    assert_eq!(captured.observation.candidates[0].relation, PageWriterRelation::TargetObjectWrite);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 18);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
