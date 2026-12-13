use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::RequestMemoryMembership;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn waiting_grant_row() -> NativeRow {
    replace(
        &grant_row(),
        &[
            ("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())),
            ("blocking_session_id", Val::Int(0)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(40_000)),
        ],
    )
}

async fn focused_request() -> (ActivityRequestFocus, CollectionRequest) {
    let (_, focus) = activity_focus(
        waiting_grant_row(),
        "original-execution-grant-wait",
        b"original execution-grant native manifest",
    )
    .await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            Box::new(focus.clone()),
        ),
        budget: culprit_mssql_provider::capture_budgets::request_memory(&CollectionBudget::default()),
    };
    (focus, request)
}

fn focused_source(request: &CollectionRequest, changed_owner: bool) -> Box<dyn TelemetrySource> {
    let mut replies = grant_replies(vec![waiting_grant_row()], true);
    if changed_owner {
        *replies.last_mut().unwrap() = Ok(vec![replace(
            &database_context(5),
            &[("physical_incarnation", Val::Text("changed-native-generation".into()))],
        )]);
    }
    source(replies, request, None).0
}

#[tokio::test]
async fn focused_memory_exports_exact_native_participation_once_with_the_original_question_and_final_owner_check() {
    let (focus, request) = focused_request().await;
    let mut source = focused_source(&request, false);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let Some((snapshot, result)) = description.focused_request_memory_result() else {
        panic!("expected focused request memory result")
    };
    assert_eq!(result.focus, focus);
    assert_eq!(snapshot.records, 1);
    assert_eq!(result.membership, RequestMemoryMembership::Observed);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let row = export_roundtrip(&description, "focused-memory-export", records[0].clone());
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))),
        ..
    }) = row.record
    else {
        panic!("expected execution grant")
    };
    assert!(result.accepts_observation(&grant));
    assert_eq!(grant.requested_kibibytes.as_deref(), Some("9007199254740993"));
    assert!(grant.request.as_ref().unwrap().statement.is_available());
    assert!(
        !result.focus.original.statement.is_available(),
        "later SQL availability never overwrites the authenticated original"
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_final_owner_change_cannot_complete_the_focused_source() {
    let (_, request) = focused_request().await;
    let mut source = focused_source(&request, true);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_bare_snapshot_or_another_native_question_cannot_substitute_for_the_focused_capture() {
    let (_, request) = focused_request().await;
    let mut source = focused_source(&request, false);
    let mut description = source.describe().await.unwrap();
    let mut manual = request.clone();
    manual.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::CurrentRequestMemory,
    )));
    assert!(description.matches_request(&manual).is_err());
    let SourceObservation::Snapshot { snapshot, .. } = description.observation else {
        panic!("expected snapshot observation")
    };
    description.observation = SourceObservation::plain_snapshot(snapshot);
    assert!(description.matches_request(&request).is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
