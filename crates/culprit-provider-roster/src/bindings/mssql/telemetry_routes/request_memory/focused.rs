use super::*;
use crate::mssql::{EngineFact, MssqlFact, MssqlInvestigationSourceExt as _};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::reports::focus::RequestMemoryMembership;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

pub(super) fn waiting_grant_row() -> NativeRow {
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
        budget: culprit_mssql_host::native::capture_budgets::bounded(
            "mssql.focused-request-memory",
            &CollectionBudget::default(),
        ),
    };
    (focus, request)
}

fn focused_source(request: &CollectionRequest) -> Box<TelemetrySource> {
    source(grant_replies(vec![waiting_grant_row()], true), request, None).0
}

#[tokio::test]
async fn focused_memory_exports_exact_native_participation_once_with_the_original_question_and_final_owner_check() {
    let (focus, request) = focused_request().await;
    let mut source = focused_source(&request);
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
    assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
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
async fn empty_grant_membership_still_requires_the_original_member_and_role() {
    use culprit_model::error_detail::CollectionStop;
    use culprit_mssql::request_work::memory::capture::GrantParticipants;
    use culprit_protocol::{NativeReadContext, SourcePartition};

    let (focus, _) = focused_request().await;
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        database_writable: focus.database_writable,
        observed_from: focus.original_observed_at.clone(),
        observed_until: focus.original_observed_at.clone(),
    };
    let bind = |focus: &ActivityRequestFocus, context: &NativeReadContext| {
        GrantParticipants::NotObserved.bind(focus, context, &[])
    };
    assert_eq!(bind(&focus, &context).unwrap().membership, RequestMemoryMembership::NotObserved);
    // Both reads can hide when the server was started. One that says it isn't known to be the same.
    let SourcePartition::InstanceLocal { member, .. } = &context.partition else { panic!("{:?}", context.partition) };
    let partition = SourcePartition::InstanceLocal { member: member.clone(), epoch: None };
    let hidden = NativeReadContext { partition: partition.clone(), ..context.clone() };
    let of_hidden = ActivityRequestFocus { partition, epoch: None, ..focus.clone() };
    assert_eq!(bind(&of_hidden, &hidden).unwrap().membership, RequestMemoryMembership::NotObserved);
    assert_eq!(CollectionStop::from_error(&bind(&of_hidden, &context).unwrap_err()), CollectionStop::SourceChanged);

    let no_member = NativeReadContext { partition: SourcePartition::Target, ..context.clone() };
    let changed_role = NativeReadContext { database_writable: Some(!context.database_writable.unwrap()), ..context };
    for changed in [no_member, changed_role, hidden] {
        assert_eq!(CollectionStop::from_error(&bind(&focus, &changed).unwrap_err()), CollectionStop::SourceChanged);
    }
}

#[tokio::test]
async fn a_bare_snapshot_or_another_native_question_cannot_substitute_for_the_focused_capture() {
    let (_, request) = focused_request().await;
    let mut source = focused_source(&request);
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
