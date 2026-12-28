use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{
    CaptureIdentity, CaptureRevision, SourceFailure, coverage::SourceState, error::ErrorCode,
    error_detail::CollectionStop, plan::digest,
};
use culprit_mssql::request_work::page_waits::{
    PageWaitRelation, holders::PageTaskHolderRelation, writers::PageWriterTargetState,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream};

fn task_row() -> NativeRow {
    replace(
        &page_wait_row(42, "CXCONSUMER", ""),
        &[
            ("task_address", Val::Text("0000000000000101".into())),
            ("task_session_id", Val::Int(42)),
            ("task_request_id", Val::Int(0)),
            ("task_execution_context_id", Val::Int(1)),
            ("task_wait_type", Val::Text("PAGELATCH_EX".into())),
            ("task_wait_duration_ms", Val::Int(9_007_199_254_740_993)),
            ("task_resource_description", Val::Text("7:1:4144".into())),
            ("task_resource_address", Val::Text("00000000DDDD0001".into())),
            ("task_blocking_address", Val::Text("00000000AAAA0001".into())),
            ("task_blocking_session_id", Val::Int(43)),
            ("task_blocking_execution_context_id", Val::Int(0)),
        ],
    )
}

fn checked_task(ordinal: usize, row: &NativeRow) -> NativeRow {
    let participant = participant_row(ordinal, row);
    let mut fields: Vec<(String, Val)> = participant.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    fields.push(("waits_listed".into(), Val::Bool(true)));
    for (output, input) in [
        ("checked_task_address", "task_address"),
        ("checked_task_session_id", "task_session_id"),
        ("checked_task_request_id", "task_request_id"),
        ("checked_task_execution_context_id", "task_execution_context_id"),
        ("checked_task_wait_type", "task_wait_type"),
        ("checked_task_resource", "task_resource_description"),
    ] {
        fields.push((output.into(), native_val(row, input).clone()));
    }
    let refs: Vec<(&str, Val)> = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    NativeRow::of(&refs)
}

fn task_wait_replies(rows: Vec<NativeRow>) -> Replies {
    let checks: Vec<_> = rows.iter().enumerate().map(|(index, row)| checked_task(index, row)).collect();
    let mut replies = successful_replies(rows);
    replies[3] = Ok(checks.clone());
    replies[5] = Ok(vec![header_row(0, 4144)]);
    replies[6] = Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE value=N'private-task-canary'")]);
    replies[8] = Ok(vec![header_row(0, 4144)]);
    replies[9] = Ok(checks);
    replies
}

fn holder_point(task: &NativeRow, owner: &NativeRow) -> Vec<NativeRow> {
    vec![
        merge_rows(task, &checked_task(0, task), &[("actor_user_process", Val::Bool(true))]),
        merge_rows(
            owner,
            &participant_row(1, owner),
            &[
                ("task_visibility", Val::Bool(true)),
                ("waits_listed", Val::Bool(true)),
                ("actor_user_process", Val::Bool(true)),
                ("holder_task_address", Val::Text("00000000AAAA0001".into())),
                ("holder_session_id", Val::Int(43)),
                ("holder_request_id", Val::Int(0)),
                ("holder_execution_context_id", Val::Int(0)),
            ],
        ),
    ]
}

fn holder_replies() -> Replies {
    let task = task_row();
    let owner = activity_metadata_row(43);
    let mut replies = task_wait_replies(vec![task.clone()]);
    let healthy = replies[4].as_ref().unwrap().clone();
    replies[2] = Ok(holder_point(&task, &owner));
    replies.extend([
        Ok(vec![details(0, "INSERT dbo.orders(id) VALUES(7)")]),
        Ok(healthy),
        Ok(vec![header_row(0, 4144)]),
        Ok(holder_point(&task, &owner)),
        Ok(vec![page_context(5)]),
        Ok(vec![page_context(5)]),
    ]);
    replies
}

async fn holder_request() -> CollectionRequest {
    let (_, participant) = activity_focus(task_row(), "original-task-activity", b"original-task-activity").await;
    let mut page_replies = task_wait_replies(vec![task_row()]);
    page_replies.push(Ok(vec![page_context(5)]));
    let page_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        budget: CollectionBudget::default(),
    };
    let (mut page_source, _) = source(page_replies, &page_request, None);
    let page_description = page_source.describe().await.unwrap();
    let page_records = drain_stream(page_source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(page_source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = page_source.close().await;
    let page_capture = CaptureIdentity {
        observation_id: "original-task-page".into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-native-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let exported = ExportedRecord::new_in(
        &page_description,
        &page_capture,
        page_records.into_iter().next().unwrap(),
        roster.require(&page_description.target.engine()).unwrap(),
    )
    .unwrap();
    let page_ref =
        DiagnosticEvidenceRef::from_export(&page_description, &digest(b"original-task-page"), &exported, 0).unwrap();
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))),
        ..
    }) = exported.record
    else {
        panic!("expected page wait")
    };
    let focus = PageTaskHolderFocus {
        participant,
        page: page_ref,
        address: page.observed_address.unwrap(),
        task: page.task_wait.clone().unwrap(),
        target: page.target.clone().unwrap(),
        original_observed_until: page.observed_until.clone(),
    };
    assert!(focus.is_valid());
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::mssql::selections::page_task_holders_selection(Box::new(focus)),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn holder_recipe_is_selector_required_investigation_only_and_lazy() {
    let mut request = holder_request().await;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    let source = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert_eq!(source.query_count(), 0);
    request.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::PageTaskHolders,
    )));
    assert!(request.validate().is_err());
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
}

#[tokio::test]
async fn one_partial_aggregate_exports_exact_task_holder_identity_and_is_verified_on_the_same_native_owner() {
    let request = holder_request().await;
    let (mut source, _) = source(holder_replies(), &request, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, database_writable })),
        ..
    } = &description.observation
    else {
        panic!("holder source")
    };
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)));
    assert_eq!(snapshot.records, 1);
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(*database_writable, focus.participant.database_writable);
    assert_eq!(source.query_count(), 16);
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("holder row")
    };
    assert_eq!(records.len(), 1);
    let canonical = export_roundtrip(&description, "holder-export", records[0].clone());
    let TelemetryRecord::Operational(row) = &canonical.record else { panic!("operational row") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(point))) = &row.body else {
        panic!("task holder body")
    };
    assert_eq!(point.before.holder.relation, PageTaskHolderRelation::QualifiedRequest);
    assert_eq!(point.before.holder.request.as_ref().unwrap().key.session.id, "43");
    assert_eq!(point.page.as_ref().unwrap().request.key.session.id, "42");
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 17);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn optional_sql_permission_and_size_failures_preserve_native_actor_and_distinct_payload_and_coverage_reasons() {
    let request = holder_request().await;
    for oversized in [false, true] {
        let mut replies = holder_replies();
        replies[11] = if oversized {
            let row = &replies[11].as_ref().unwrap()[0];
            Ok(vec![replace(row, &[("bytes", Val::Int(1_000_000)), ("payload", Val::Null)])])
        } else {
            Err(scripted::refusal(ErrorCode::PermissionDenied, 300))
        };
        let (mut source, _) = source(replies, &request, None);
        let description = source.describe().await.unwrap();
        let coverage = &description.observation.snapshot().unwrap().sources[0];
        assert_eq!(coverage.stopped, (!oversized).then_some(CollectionStop::SourceUnavailable));
        assert_eq!(coverage.error_code, (!oversized).then_some(ErrorCode::PermissionDenied));
        let CollectionRead::Page { records, .. } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("row")
        };
        let TelemetryRecord::Operational(row) = &records[0] else { panic!("operational") };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(point))) = &row.body else {
            panic!("holder")
        };
        assert_eq!(point.before.wait, PageWaitRelation::OriginalObserved);
        assert_eq!(point.before.holder.relation, PageTaskHolderRelation::QualifiedRequest);
        assert!(matches!(
            &point.before.holder.request.as_ref().unwrap().statement,
            DefinitionPayload::Unavailable { reason }
                if *reason == if oversized { PayloadUnavailable::Oversized } else { PayloadUnavailable::Restricted }
        ));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_task_visibility_is_unavailable_not_disappearance_and_performs_no_payload_or_page_work() {
    let request = holder_request().await;
    let replies = holder_replies();
    let supplied = &replies[2].as_ref().unwrap()[0];
    let hidden_fields: Vec<(&str, Val)> = supplied
        .columns()
        .map(|(name, value)| {
            (
                name,
                if name == "task_visibility" {
                    Val::Bool(false)
                } else if name.starts_with("task_") || name.starts_with("checked_task_") {
                    Val::Null
                } else {
                    value.clone()
                },
            )
        })
        .collect();
    let hidden = NativeRow::of(&hidden_fields);
    let (mut source, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![page_context(5)]),
            Ok(vec![hidden.clone()]),
            Ok(vec![page_context(5)]),
            Ok(vec![hidden]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
        ],
        &request,
        None,
    );
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.sources[0].stopped, Some(CollectionStop::SourceUnavailable));
    let hidden = SourceFailure::missing(culprit_mssql::rights::SERVER_STATE);
    assert_eq!(snapshot.sources[0].failure(), Some(hidden), "it names the right that would show the task");
    assert_eq!(snapshot.records, 1);
    assert_eq!(source.query_count(), 6);
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("row")
    };
    let TelemetryRecord::Operational(row) = &records[0] else { panic!("operational") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(point))) = &row.body else {
        panic!("holder")
    };
    assert_eq!(point.target_state, PageWriterTargetState::Unavailable);
    assert!(point.page.is_none());
    assert_eq!(point.before.wait, PageWaitRelation::Unqualified);
    assert_eq!(point.after.wait, PageWaitRelation::Unqualified);
    assert_eq!(point.before.holder.relation, PageTaskHolderRelation::Unavailable);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_or_unconfirmed_holder_source_never_verifies_or_reopens_the_reader() {
    let request = holder_request().await;
    let (mut source, trace) = source(holder_replies(), &request, None);
    trace.pause_on_query(3);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.describe()).await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(source.query_count(), 3);
}
