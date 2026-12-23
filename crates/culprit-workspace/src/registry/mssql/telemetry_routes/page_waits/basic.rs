use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotInput;
use culprit_model::{coverage::SourceState, error_detail::CollectionStop, plan::digest};
use culprit_mssql::request_work::page_waits::{
    PageIndexOperationRelation, PageIndexOperations, PageWaitRequestState, PageWaitResolution,
    capture::ActivityRequestSelector,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, NativeReadContext, SourceShutdown, TelemetryRange, TelemetryStream,
};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

async fn focused_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(wait_focus().await),
        ),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn unavailable_task_visibility_keeps_frozen_coordinator_rows_and_empty_scope_partial() {
    for present in [true, false] {
        let mut replies = if present {
            successful_replies(vec![replace(
                &page_wait_row(42, "PAGELATCH_EX", "7:1:4144"),
                &[("task_visibility", Val::Bool(false))],
            )])
        } else {
            let empty = replace(&page_context(5), &[("task_visibility", Val::Bool(false))]);
            vec![Ok(vec![azure_platform()]), Ok(vec![page_context(5)]), Ok(vec![empty]), Ok(vec![page_context(5)])]
        };
        replies.push(Ok(vec![page_context(5)]));
        let (mut source, _) = source(replies, &request(), None);
        let description = source.describe().await.unwrap();
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.records, u32::from(present));
        assert_eq!(snapshot.sources[0].state, SourceState::Partial);
        assert!(!snapshot.sources[0].complete_scope);
        assert_eq!(snapshot.sources[0].stopped, Some(CollectionStop::SourceUnavailable));
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("expected operational page")
        };
        assert!(next_cursor.is_none());
        assert_eq!(records.len(), usize::from(present));
        if present {
            let TelemetryRecord::Operational(Observation {
                body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(row))),
                ..
            }) = &records[0]
            else {
                panic!("expected page wait")
            };
            assert!(row.task_wait.is_none());
            assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn disappeared_focus_remains_a_published_typed_outcome_with_the_original_parent() {
    let request = focused_request().await;
    let (mut source, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
        ],
        &request,
        None,
    );
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result })),
        ..
    } = &description.observation
    else {
        panic!("expected focused page wait result")
    };
    assert_eq!(snapshot.records, 0);
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert_eq!(result.request, PageWaitRequestState::Missing);
    let CollectionSelection::Snapshot {
        input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Wait(focus), .. }),
        ..
    } = &request.selection
    else {
        panic!("expected wait focus")
    };
    assert_eq!(result.focus, **focus);
    assert_eq!(source.query_count(), 4);
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { records, next_cursor: None } if records.is_empty()
    ));
    assert_eq!(source.query_count(), 4, "paging the retained terminal outcome performs no native work");
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_page_rows_and_parent_descriptor_have_exact_export_identity() {
    let mut supplied = successful_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    supplied.push(Ok(vec![page_context(5)]));
    let request = focused_request().await;
    let (mut source, _) = source(supplied, &request, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert!(matches!(description.observation.range().unwrap(), TelemetryRange::Focused { .. }));
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    assert_eq!(records.len(), 1);
    let exported = export_roundtrip(&description, "focused-child", records[0].clone());
    assert!(exported.record.is_valid());
    let TelemetryRecord::Operational(row) = exported.record else { panic!("expected operational record") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))) = row.body else {
        panic!("expected page wait")
    };
    assert!(page.target.is_some());
    assert_eq!(page.statement_identity.as_ref(), page.request.statement_identity.as_ref());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_retired_focused_native_request_cannot_authorize_any_later_sql_or_publication() {
    let request = focused_request().await;
    let (mut source, trace) = source(vec![Ok(vec![azure_platform()]), Ok(vec![page_context(5)])], &request, None);
    trace.pause_on_query(3);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.describe()).await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 3);
}

#[tokio::test]
async fn explicit_page_dataset_exports_the_same_waiters_targets_and_redacted_sql_then_rechecks_authority() {
    let mut replies = successful_replies(vec![
        page_wait_row(42, "PAGELATCH_EX", "7:1:4144"),
        page_wait_row(43, "PAGEIOLATCH_SH", "7:1:4144"),
    ]);
    replies.push(Ok(vec![page_context(5)]));
    let (mut source, _) = source(replies, &request(), None);
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)));
    assert_eq!(snapshot.records, 2);
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.query_count(), 11);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 11);
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected operational page")
        };
        assert_eq!(records.len(), 1);
        let exported = export_roundtrip(&description, "page-fixture", records[0].clone());
        let TelemetryRecord::Operational(operational) = exported.record else { panic!("expected operational") };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(row))) = operational.body else {
            panic!("expected page wait")
        };
        assert!(row.is_valid());
        assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        assert_eq!(row.request.client.as_ref().unwrap().application.as_deref(), Some("app"));
        assert!(!serde_json::to_string(&row).unwrap().contains("private-page-canary"));
        pages += 1;
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 2);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn source_changes_after_frozen_page_delivery_cannot_verify_the_capture() {
    let mut replies = successful_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    replies.push(Ok(vec![replace(&page_context(5), &[("physical_incarnation", Val::Text("replacement".into()))])]));
    let (mut source, _) = source(replies, &request(), None);
    source.describe().await.unwrap();
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { next_cursor: None, .. }
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn frozen_collection_exports_the_exact_index_point_and_qualification() {
    let mut supplied = index_operations_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    supplied.push(Ok(vec![page_context(5)]));
    let (mut source, _) = source(supplied, &request(), None);
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    let exported = export_roundtrip(&description, "index-point", records[0].clone());
    let TelemetryRecord::Operational(operational) = exported.record else { panic!("expected operational") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(point))) = operational.body else {
        panic!("expected page wait")
    };
    assert!(matches!(
        point.index_operations,
        Some(PageIndexOperations::Observed { relation: PageIndexOperationRelation::CheckedTarget, .. })
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn outer_caller_timeout_cannot_turn_unconfirmed_native_shutdown_into_a_verified_capture() {
    let supplied = index_operations_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    let (mut source, trace) = source(supplied, &request(), None);
    trace.pause_on_query(10);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.describe()).await.is_err());
    let queries = source.query_count();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), queries, "no authority recheck after a closed uncertain native owner");
}

#[tokio::test]
async fn original_page_source_retains_only_the_already_read_native_database_role_without_more_queries() {
    for (value, expected) in
        [(Val::Text("READ_WRITE".into()), Some(true)), (Val::Text("READ_ONLY".into()), Some(false)), (Val::Null, None)]
    {
        let native = replace(&page_context(5), &[("updateability", value)]);
        let replies = vec![
            Ok(vec![azure_platform()]),
            Ok(vec![native.clone()]),
            Ok(vec![native.clone()]),
            Ok(vec![native.clone()]),
            Ok(vec![native]),
        ];
        let (mut source, _) = source(replies, &request(), None);
        assert_eq!(source.query_count(), 0);
        let description = source.describe().await.unwrap_or_else(|error| {
            panic!("empty native role {expected:?}, queries {}: {error:?}", source.query_count())
        });
        let SourceObservation::Snapshot {
            snapshot,
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable, .. })),
            ..
        } = &description.observation
        else {
            panic!("native page role header")
        };
        assert_eq!(*database_writable, expected);
        assert_eq!(description.snapshot_read_context().unwrap().database_writable, expected);
        assert!(description.matches_request(&request()).is_ok());
        assert_eq!(snapshot.records, 0);
        assert!(!snapshot.sources[0].complete_scope);
        assert_eq!(source.query_count(), 4);
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("the empty native stream must still be drained")
        };
        assert!(records.is_empty());
        assert!(next_cursor.is_none());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::verified_if(expected.is_some()));
        assert_eq!(source.query_count(), 5, "only the original final guard owns one existing query");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn original_mapped_page_body_and_its_native_role_share_the_existing_final_guard_and_close() {
    let mut replies = successful_replies(vec![page_wait_row(42, "PAGELATCH_EX", "7:1:4144")]);
    replies.push(Ok(vec![page_context(5)]));
    let (mut source, _) = source(replies, &request(), None);
    let description = source.describe().await.unwrap();
    assert!(matches!(
        description.observation,
        SourceObservation::Snapshot {
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable: Some(true), .. })),
            ..
        }
    ));
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("native mapped page")
    };
    assert_eq!(records.len(), 1);
    assert_eq!(source.query_count(), 11);
    for record in records {
        export_roundtrip(&description, "actual-native-page-role", record);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn paired_task_population_echoes_the_original_capture_in_the_same_reader_without_more_native_calls() {
    let focus = wait_focus().await;
    let activity = focus.participant.parent.capture_ref();
    let paired_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: culprit_core::facts::mssql::page_wait_tasks_selection(
            activity.clone(),
            Box::new(NativeReadContext {
                target: focus.participant.target.clone(),
                partition: focus.participant.partition.clone(),
                observed_from: focus.participant.original_observed_at.clone(),
                observed_until: focus.participant.original_observed_at.clone(),
                database_writable: focus.participant.database_writable,
            }),
            vec![ActivityRequestSelector {
                key: focus.participant.original.key.clone(),
                statement_identity: focus.participant.statement_identity.clone().unwrap(),
            }],
        ),
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
        ],
        &paired_request,
        None,
    );
    assert_eq!(source.query_count(), 0);
    let description = source.describe().await.unwrap();
    assert!(matches!(
        &description.observation,
        SourceObservation::Snapshot {
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { original_activity: Some(original), .. })),
            ..
        } if original == &activity
    ));
    assert!(description.matches_request(&paired_request).is_ok());
    assert!(matches!(description.observation.range().unwrap(), TelemetryRange::Focused { .. }));
    assert!(description.matches_request(&request()).is_err());
    let mut other = paired_request.clone();
    let CollectionSelection::Snapshot { input: Some(SnapshotInput::Target(target)), .. } = &mut other.selection else {
        panic!()
    };
    let EngineFact::Mssql(MssqlFact::PageWaitTasksSelection { activity, .. }) = target.as_mut() else { panic!() };
    activity.manifest_sha256 = digest(b"different-original-capture");
    assert!(description.matches_request(&other).is_err());
    assert_eq!(source.query_count(), 4);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("the empty paired stream must still be drained")
    };
    assert!(records.is_empty());
    assert!(next_cursor.is_none());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn known_empty_native_population_has_a_valid_partial_header_before_frozen_paging() {
    let request = request();
    let (mut owner, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
            Ok(vec![page_context(5)]),
        ],
        &request,
        None,
    );
    let description = owner.describe().await.unwrap();
    assert!(description.partition_is_consistent(), "{description:?}");
    assert!(description.observation.covers_request(), "{description:?}");
    assert!(description.matches_request(&request).is_ok(), "{description:?}");
    assert_eq!(owner.query_count(), 4);
    let CollectionRead::Page { records, next_cursor: None } =
        owner.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("bounded task population");
    };
    assert!(records.is_empty());
    assert_eq!(owner.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(owner.query_count(), 5);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}
