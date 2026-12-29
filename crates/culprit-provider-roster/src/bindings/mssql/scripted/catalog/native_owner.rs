use super::*;
use culprit_model::{error_detail::CollectionStop, time::canonical_time};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

pub(super) const FROM: &str = "2020-01-01T06:02:00Z";
pub(super) const UNTIL: &str = "2020-01-01T06:02:01Z";

pub(super) fn authority(edition: i64, writable: bool, at: &str) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", if edition == 5 { Val::Text("logical".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical".into()) } else { Val::Null }),
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("observed_at", Val::Text(at.into())),
            ("major", Val::Int(if matches!(edition, 5 | 8) { 12 } else { 16 })),
            ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
        ],
    )
}

fn native_owner(edition: i64, row: NativeRow) -> Replies {
    let major = culprit_mssql::row::integer(&row, "major").unwrap().to_string();
    vec![
        Ok(vec![replace(&instance_metadata(), &[("edition", Val::Int(edition)), ("major", Val::Text(major))])]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![row]),
    ]
}

pub(super) fn replies(read: impl Into<Catalog>, edition: i64, before: NativeRow, after: NativeRow) -> Replies {
    let read = read.into();
    let mut replies = vec![Ok(vec![NativeRow::of(&[("edition", Val::Int(edition))])])];
    replies.extend(native_owner(edition, before));
    if read.proves_visibility() {
        replies.push(Ok(vec![native::clock(FROM)]));
    }
    replies.push(Ok(vec![instance_pressure()]));
    replies.extend(read.layout().map(Ok));
    replies.extend((0..read.statements()).map(|_| Ok(vec![instance_pressure()])));
    replies.extend(native_owner(edition, after));
    if read.proves_visibility() {
        replies.push(Ok(vec![native::clock(UNTIL)]));
    }
    replies
}

fn source(read: impl Into<Catalog> + Copy, script: StreamScript, budget: CollectionBudget) -> (Source, Arc<ReadTrace>) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(catalog_dataset(read)),
        budget,
    };
    bind(read.into(), &request, script)
}

async fn completes(read: Catalog, edition: i64, writable: bool) {
    let script = StreamScript {
        replies: replies(read, edition, authority(edition, writable, FROM), authority(edition, writable, UNTIL)),
        batches: vec![batch(read.row(), true)],
        generation: Some(1),
        ..Default::default()
    };
    let (mut source, trace) = source(read, script, CollectionBudget::default());
    assert_eq!(source.query_count(), 0);
    let initial = source.describe().await.unwrap();
    assert!(initial.target.database().unwrap().incarnation.is_none());
    assert!(initial.partition.is_qualified());
    assert!(matches!(initial.partition, SourcePartition::InstanceLocal { .. }));
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(catalog_dataset(read).stream(), None).await.unwrap()
    else {
        panic!("catalog page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let completion = source.finish().await.unwrap();
    let completed = initial.completed(completion).unwrap().unwrap();
    let context = completed.snapshot_read_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.database_writable, Some(writable));
    assert_eq!(context.observed_from, canonical_time(FROM).unwrap());
    assert_eq!(context.observed_until, canonical_time(UNTIL).unwrap());
    assert_eq!(context.partition, initial.partition);
    assert!(matches!(
        completed.observation,
        SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None, .. }
    ));
    let statements = read.statements();
    assert_eq!(trace.stream_count(), statements);
    let index_access_probe = u32::from(read == Catalog::Listed(CatalogRead::Indexes));
    assert!(source.query_count() + SESSION_SETUP_QUERIES <= 11 + index_access_probe + 2 * statements);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn every_catalog_uses_the_same_stream_and_decoders_under_exact_boxed_or_managed_native_ownership() {
    for edition in [2, 3, 4, 8] {
        for writable in [true, false] {
            for read in [
                Catalog::Listed(CatalogRead::Tables),
                Catalog::Listed(CatalogRead::Indexes),
                Catalog::IndexOperations,
                Catalog::Listed(CatalogRead::Partitions),
                Catalog::Listed(CatalogRead::Columns),
                Catalog::Listed(CatalogRead::Statistics),
                Catalog::Listed(CatalogRead::ForeignKeys),
                Catalog::Listed(CatalogRead::CheckConstraints),
                Catalog::Listed(CatalogRead::Objects),
                Catalog::Listed(CatalogRead::Triggers),
            ] {
                completes(read, edition, writable).await;
            }
        }
    }
}

#[tokio::test]
async fn changed_file_recovery_creation_member_process_role_or_transport_cannot_certify_a_drained_catalog() {
    for edition in [3, 8] {
        for (field, value) in [
            ("database_file_guid", Val::Text("different-native-file".into())),
            ("database_guid", Val::Text("different-native-database".into())),
            ("recovery_fork_guid", Val::Text("different-native-fork".into())),
            ("database_created_without_offset", Val::Text("2020-01-01T05:00:00".into())),
            ("updateability", Val::Text("READ_ONLY".into())),
        ] {
            let after = replace(&authority(edition, true, UNTIL), &[(field, value)]);
            let script = StreamScript {
                replies: replies(CatalogRead::Tables, edition, authority(edition, true, FROM), after),
                batches: vec![batch(native::row(CatalogRead::Tables), true)],
                generation: Some(1),
                ..Default::default()
            };
            let (mut source, _) = source(CatalogRead::Tables, script, CollectionBudget::default());
            source.describe().await.unwrap();
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
            assert_eq!(
                CollectionStop::from_error(&source.finish().await.unwrap_err()),
                CollectionStop::SourceChanged,
                "{field}"
            );
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
        for change in ["member", "process", "transport"] {
            let mut data =
                replies(CatalogRead::Tables, edition, authority(edition, true, FROM), authority(edition, true, UNTIL));
            if change == "member" {
                let Ok(rows) = &data[8] else { panic!() };
                data[8] = Ok(vec![replace(&rows[0], &[("server_name", Val::Text("different-member".into()))])]);
            } else if change == "process" {
                data[9] = Ok(vec![instance_epoch(101)]);
            }
            let script = StreamScript {
                replies: data,
                batches: vec![batch(native::row(CatalogRead::Tables), true)],
                generation: Some(1),
                change_generation_at: (change == "transport").then_some(10),
                ..Default::default()
            };
            let (mut source, _) = source(CatalogRead::Tables, script, CollectionBudget::default());
            source.describe().await.unwrap();
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
            assert_eq!(
                CollectionStop::from_error(&source.finish().await.unwrap_err()),
                CollectionStop::SourceChanged,
                "{change}"
            );
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn missing_native_owner_role_or_transport_stops_before_pressure_layout_and_stream() {
    for field in ["database_file_guid", "database_guid", "recovery_fork_guid", "updateability"] {
        let mut data = replies(CatalogRead::Tables, 8, authority(8, true, FROM), authority(8, true, UNTIL));
        data[3] = Ok(vec![replace(&authority(8, true, FROM), &[(field, Val::Null)])]);
        let script = StreamScript { replies: data, generation: Some(1), ..Default::default() };
        let (mut source, trace) = source(CatalogRead::Tables, script, CollectionBudget::default());
        assert!(source.describe().await.is_err(), "{field}");
        assert_eq!(source.query_count(), 4);
        assert_eq!(trace.stream_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let script = StreamScript {
        replies: replies(CatalogRead::Tables, 8, authority(8, true, FROM), authority(8, true, UNTIL)),
        ..Default::default()
    };
    let (mut source, trace) = source(CatalogRead::Tables, script, CollectionBudget::default());
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceUnavailable);
    assert_eq!(source.query_count(), 4);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn hidden_initial_metadata_never_becomes_an_empty_catalog_and_lost_final_visibility_stays_partial() {
    for final_visibility in [false, true] {
        let mut data = replies(CatalogRead::Tables, 8, authority(8, true, FROM), authority(8, true, UNTIL));
        let position = if final_visibility { 11 } else { 4 };
        data[position] = Ok(vec![replace(&native::clock(UNTIL), &[("metadata_visibility", Val::Int(0))])]);
        let script = StreamScript {
            replies: data,
            batches: vec![batch(native::row(CatalogRead::Tables), true)],
            generation: Some(1),
            ..Default::default()
        };
        let (mut source, trace) = source(CatalogRead::Tables, script, CollectionBudget::default());
        if !final_visibility {
            assert_eq!(source.describe().await.unwrap_err().code, culprit_model::error::ErrorCode::PermissionDenied);
            assert_eq!(trace.stream_count(), 0);
        } else {
            let initial = source.describe().await.unwrap();
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            let coverage = &completed.observation.snapshot().unwrap().sources[0];
            assert_eq!(coverage.state, culprit_model::coverage::SourceState::Partial);
            assert!(!coverage.complete_scope);
            assert_eq!(coverage.error_code, Some(culprit_model::error::ErrorCode::PermissionDenied));
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn only_a_drained_single_stream_can_recheck_and_empty_scope_is_confirmed_without_interleaved_sql() {
    for empty in [false, true] {
        let batches = if empty {
            vec![Ok(ReadBatch { rows: vec![], complete: true })]
        } else {
            vec![batch(native::row(CatalogRead::Tables), false), Ok(ReadBatch { rows: vec![], complete: true })]
        };
        let script = StreamScript {
            replies: replies(CatalogRead::Tables, 8, authority(8, true, FROM), authority(8, true, UNTIL)),
            batches,
            generation: Some(1),
            ..Default::default()
        };
        // A page waits for the next batch until it's full. The first row fills this one, so the server isn't done with it.
        let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
        let (mut source, trace) = source(CatalogRead::Tables, script, budget);
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { next_cursor, .. } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(next_cursor.is_some(), !empty, "whether the server can have more rows");
        if !empty {
            let count = source.query_count();
            assert!(source.finish().await.is_err());
            assert_eq!(source.query_count(), count, "no final metadata query while native cursor is active");
            source.read_page(TelemetryStream::OperationalSamples, next_cursor.as_deref()).await.unwrap();
        }
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        let coverage = &completed.observation.snapshot().unwrap().sources[0];
        assert_eq!(
            coverage.state,
            if empty {
                culprit_model::coverage::SourceState::Empty
            } else {
                culprit_model::coverage::SourceState::Collected
            }
        );
        assert_eq!(trace.stream_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn foreign_rows_late_errors_and_a_caller_that_cannot_pay_final_proof_never_publish_complete_catalogs() {
    for case in ["foreign-row", "late-error", "caller-14"] {
        let row = if case == "foreign-row" {
            replace(&native::row(CatalogRead::Tables), &[("database_id", Val::Int(6))])
        } else {
            native::row(CatalogRead::Tables)
        };
        let batches = if case == "late-error" {
            vec![Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed))]
        } else {
            vec![batch(row, true)]
        };
        let script = StreamScript {
            replies: replies(CatalogRead::Tables, 8, authority(8, true, FROM), authority(8, true, UNTIL)),
            batches,
            unconfirmed_shutdown: case == "late-error",
            generation: Some(1),
            ..Default::default()
        };
        let budget =
            CollectionBudget { max_queries: if case == "caller-14" { 14 } else { 15 }, ..CollectionBudget::default() };
        let (mut source, trace) = source(CatalogRead::Tables, script, budget);
        source.describe().await.unwrap();
        let page = source.read_page(TelemetryStream::OperationalSamples, None).await;
        let stop = if case == "caller-14" {
            page.unwrap();
            CollectionStop::from_error(&source.finish().await.unwrap_err())
        } else {
            CollectionStop::from_error(&page.unwrap_err())
        };
        assert_eq!(
            stop,
            match case {
                "foreign-row" => CollectionStop::SourceChanged,
                "late-error" => CollectionStop::CancellationUnconfirmed,
                _ => CollectionStop::QueryLimit,
            }
        );
        let count = source.query_count();
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), count);
        assert_eq!(
            source.close().await,
            if case == "late-error" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
        );
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn unsupported_boxed_profile_cannot_borrow_managed_or_azure_catalog_admission() {
    let mut data = replies(CatalogRead::Tables, 3, authority(3, true, FROM), authority(3, true, UNTIL));
    let Ok(platform) = &mut data[1] else { panic!() };
    platform[0] = replace(&platform[0], &[("major", Val::Text("17".into()))]);
    let Ok(before) = &mut data[3] else { panic!() };
    before[0] = replace(&before[0], &[("major", Val::Int(17))]);
    let script = StreamScript { replies: data, generation: Some(1), ..Default::default() };
    let (mut source, trace) = source(CatalogRead::Tables, script, CollectionBudget::default());
    assert_eq!(source.describe().await.unwrap_err().code, culprit_model::error::ErrorCode::Unsupported);
    assert_eq!(source.query_count(), 4);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
