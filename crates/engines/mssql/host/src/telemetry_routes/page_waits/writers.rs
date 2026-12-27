use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_model::{CaptureIdentity, CaptureRevision, coverage::SourceState, plan::digest};
use culprit_mssql::request_work::page_waits::writers::PageWaitWriterRequest;
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeRecordIdentity, SourceShutdown, TelemetryStream,
};

const STATEMENT: &str = "INSERT INTO dbo.orders(id) VALUES (1)";

fn write_plan() -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"{STATEMENT}\" StatementType=\"INSERT\"><QueryPlan><RelOp NodeId=\"1\" PhysicalOp=\"Clustered Index Insert\" LogicalOp=\"Insert\" EstimateRows=\"1\" EstimateRebinds=\"0\" EstimateRewinds=\"0\" EstimateCPU=\"0.001\" EstimateIO=\"0.01\" EstimatedTotalSubtreeCost=\"0.1\" Parallel=\"false\"><Update><Object Database=\"[shop]\" Schema=\"[dbo]\" Table=\"[orders]\" Index=\"[PK_orders]\"/></Update></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

fn writer_payload(statement: &str, plan: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("statement_bytes", Val::Int((statement.encode_utf16().count() * 2) as i64)),
        ("statement", Val::Text(statement.into())),
        ("plan_bytes", Val::Int((plan.encode_utf16().count() * 2) as i64)),
        ("plan", Val::Text(plan.into())),
        ("statement_changing", Val::Bool(false)),
        ("plan_changing", Val::Bool(false)),
        ("encrypted", Val::Bool(false)),
    ])
}

fn writer_replies() -> Replies {
    let wait = page_wait_row(42, "PAGELATCH_EX", "7:1:4144");
    let writer = activity_metadata_row(43);
    let mut replies = successful_replies(vec![wait.clone()]);
    let healthy = replies[4].as_ref().unwrap().clone();
    replies.extend([
        Ok(vec![
            merge_rows(&writer, &participant_row(0, &writer), &[]),
            merge_rows(&wait, &participant_row(1, &wait), &[]),
        ]),
        Ok(healthy.clone()),
        Ok(vec![writer_payload(STATEMENT, &write_plan())]),
        Ok(vec![participant_row(0, &writer), participant_row(1, &wait)]),
        Ok(healthy),
        Ok(vec![header_row(0, 4144)]),
        Ok(vec![page_context(5)]),
        Ok(vec![page_context(5)]),
    ]);
    replies
}

async fn writer_request() -> CollectionRequest {
    let waiter = wait_focus().await;
    let mut page_replies = successful_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    page_replies.push(Ok(vec![page_context(5)]));
    let page_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(waiter.clone()),
        ),
        budget: CollectionBudget::default(),
    };
    let (mut page_source, _) = source(page_replies, &page_request, None);
    let page_description = page_source.describe().await.unwrap();
    let page_records = drain_stream(page_source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(page_source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = page_source.close().await;
    let roster = culprit_portable_roster::builtin_roster();
    let page_capture = CaptureIdentity {
        observation_id: "original-page".into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-native-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        &page_description,
        &page_capture,
        page_records.into_iter().next().unwrap(),
        roster.require(&page_description.target.engine()).unwrap(),
    )
    .unwrap();
    let page_ref =
        DiagnosticEvidenceRef::from_export(&page_description, &digest(b"original-page"), &exported, 0).unwrap();
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))),
        ..
    }) = exported.record
    else {
        panic!("expected page wait")
    };
    let (_, candidate_focus) =
        activity_focus(activity_metadata_row(43), "original-writer-candidate", b"original-writer-candidate").await;
    let mut parent = waiter.participant().parent.clone();
    parent.native_key = NativeRecordIdentity::Activity(candidate_focus.original.key.clone());
    parent.record_id = digest(b"original-candidate").into();
    parent.row_ordinal = 1;
    let focus = PageWaitWriterFocus {
        waiter,
        page: page_ref,
        address: page.observed_address.unwrap(),
        target: page.target.clone().unwrap(),
        candidates: vec![PageWaitWriterRequest {
            parent,
            key: candidate_focus.original.key,
            statement_identity: candidate_focus.statement_identity.unwrap(),
        }],
    };
    assert!(focus.is_valid());
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: culprit_core::facts::mssql::page_wait_writers_selection(Box::new(focus)),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn writer_source_is_lazy() {
    let request = writer_request().await;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    let source = MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn the_writer_receipt_cannot_replace_the_original_page_source() {
    let request = writer_request().await;
    let (mut source, _) = source(writer_replies(), &request, None);
    let mut description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let SourceObservation::Snapshot { snapshot, .. } = &mut description.observation else { panic!() };
    description.source = "unrelated-point".into();
    snapshot.sources[0].source.clone_from(&description.source);
    assert!(snapshot.is_valid());
    assert!(description.matches_request(&request).is_err());
}

#[tokio::test]
async fn writer_source_publishes_one_partial_aggregate_and_verifies_the_same_owner_before_close() {
    let request = writer_request().await;
    let (mut source, _) = source(writer_replies(), &request, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, database_writable })),
        ..
    } = &description.observation
    else {
        panic!("writer header")
    };
    assert_eq!(snapshot.records, 1);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert_eq!(*database_writable, focus.waiter.participant().database_writable);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("native row")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    assert_eq!(source.query_count(), 18);
    assert!(matches!(
        &records[0],
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWaitWriters(row))),
            ..
        }) if row.candidates[0].relation == PageWriterRelation::TargetObjectWrite
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 19);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
