use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::SourceState, error::ErrorCode, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::resources::managed_instance::{MssqlManagedInstanceResourceHistory, layout};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};
use culprit_read::ReadBatch;

fn mi_metadata(at: &str) -> NativeRow {
    replace(&instance_metadata(), &[("edition", Val::Int(8)), ("observed_at", Val::Text(at.into()))])
}

fn layout_rows() -> Vec<NativeRow> {
    layout::Field::ALL
        .into_iter()
        .map(|field| {
            let (kind, length, precision, scale) = match field {
                layout::Field::Start => (42, 8, 27, 7),
                layout::Field::End => (61, 8, 23, 3),
                layout::Field::Cpu => (106, 5, 5, 2),
                layout::Field::Used => (106, 9, 18, 2),
                layout::Field::Cores => (56, 4, 10, 0),
                layout::Field::Reserved | layout::Field::Requests | layout::Field::Read | layout::Field::Written => {
                    (127, 8, 19, 0)
                }
                _ => (231, 256, 0, 0),
            };
            NativeRow::of(&[
                ("server_state", Val::Int(1)),
                ("server_performance_state", Val::Int(1)),
                ("native_object_id", Val::Int(99)),
                ("native_column", Val::Text(field.name().into())),
                ("native_type", Val::Int(kind)),
                ("native_length", Val::Int(length)),
                ("native_precision", Val::Int(precision)),
                ("native_scale", Val::Int(scale)),
            ])
        })
        .collect()
}

fn frame(start: &str, end: &str) -> NativeRow {
    let metadata = mi_metadata("2020-01-01T06:10:00Z");
    let mut fields = metadata.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("started_at_ticks", Val::Int(100)),
        ("ms_ticks", Val::Int(600)),
        ("present", Val::Int(1)),
        ("start_time", Val::Text(start.into())),
        ("end_time", Val::Text(end.into())),
        ("avg_cpu_percent", Val::Text("12.34".into())),
        ("virtual_core_count", Val::Text("8".into())),
        ("reserved_storage_mb", Val::Text("1048576".into())),
        ("storage_space_used_mb", Val::Text("9007199254740992.25".into())),
        ("io_request", Val::Text("9007199254740993".into())),
        ("io_bytes_read", Val::Text("9223372036854775807".into())),
        ("io_bytes_written", Val::Text("0".into())),
        ("resource_type", Val::Text("managed_instance".into())),
        ("resource_name", Val::Text("native-private-name".into())),
        ("sku", Val::Text("General Purpose".into())),
        ("hardware_generation", Val::Null),
    ]);
    NativeRow::of(&fields)
}

fn first() -> NativeRow {
    frame("2020-01-01T06:00:00Z", "2020-01-01T06:00:15Z")
}

fn empty_frame() -> NativeRow {
    let fields = layout::Field::ALL
        .into_iter()
        .map(|field| (field.name(), Val::Null))
        .chain(std::iter::once(("present", Val::Null)))
        .collect::<Vec<_>>();
    replace(&first(), &fields)
}

fn request() -> CollectionRequest {
    let owner = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
    };
    CollectionRequest {
        subject: CollectionSubject::Shared { resource: owner },
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

fn batches(rows: Vec<NativeRow>) -> Vec<std::result::Result<ReadBatch<NativeRow>, ScriptError>> {
    let mut batches: Vec<_> =
        rows.chunks(8).map(|chunk| Ok(ReadBatch { rows: chunk.to_vec(), complete: false })).collect();
    batches.push(Ok(ReadBatch { rows: vec![], complete: true }));
    batches
}

fn script(rows: Vec<NativeRow>) -> StreamScript {
    StreamScript {
        replies: vec![
            Ok(vec![mi_metadata("2020-01-01T06:09:59Z")]),
            Ok(layout_rows()),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![mi_metadata("2020-01-01T06:10:01Z")]),
            Ok(vec![instance_epoch(100)]),
        ],
        batches: batches(rows),
        generation: Some(1),
        ..Default::default()
    }
}

fn history(description: &CollectionDescription) -> &MssqlManagedInstanceResourceHistory {
    let SourceObservation::SampleHistory {
        scope: Some(EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        ..
    } = &description.observation
    else {
        panic!("expected managed instance resource history scope")
    };
    history
}

#[tokio::test]
async fn frozen_pages_keep_the_original_history_and_one_reader_until_exact_final_verification() {
    let mut request = request();
    request.budget.page_rows = 1;
    let (mut source, trace) =
        stream_source(script(vec![first(), frame("2020-01-01T06:00:15Z", "2020-01-01T06:00:30Z")]), &request);
    assert_eq!(source.query_count(), 0);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert_eq!(description.partition, SourcePartition::Target);
    assert_eq!(description.continuity, SourceContinuity::Unverified);
    assert_eq!(history(&description).coverage.records, 2);
    assert_eq!(history(&description).observed_at, "2020-01-01T06:10:00.000000000Z");
    assert_eq!(source.query_count(), 4);
    let records = drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await;
    assert_eq!(records.len(), 2);
    assert_eq!(source.query_count(), 4, "frozen paging sends no more history queries");
    for record in records {
        export_roundtrip(&description, "mi-native-source", record);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn native_lookahead_yields_a_retained_partial_prefix_without_extra_population_reads() {
    let mut request = request();
    request.budget.max_snapshot_rows = 1;
    let (mut source, _) =
        stream_source(script(vec![first(), frame("2020-01-01T06:00:15Z", "2020-01-01T06:00:30Z")]), &request);
    let description = source.describe().await.unwrap();
    let history = history(&description);
    assert_eq!(history.coverage.state, SourceState::Partial);
    assert!(!history.coverage.complete_scope);
    assert_eq!(history.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(history.native_rows, 2);
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await.len(), 1);
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    let _ = source.close().await;
}

#[tokio::test]
async fn delayed_empty_and_native_permission_or_layout_gaps_are_not_a_healthy_zero() {
    let (mut source, _) = stream_source(script(vec![empty_frame()]), &request());
    let description = source.describe().await.unwrap();
    assert_eq!(history(&description).coverage.state, SourceState::Partial);
    assert_eq!(history(&description).coverage.records, 0);
    assert!(!history(&description).coverage.complete_scope);
    assert!(drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;
    for denied in [false, true] {
        let layout = if denied {
            layout_rows().iter().map(|row| replace(row, &[("server_state", Val::Int(0))])).collect()
        } else {
            layout_rows()
                .into_iter()
                .filter(|row| culprit_mssql::row::text(row, "native_column").unwrap() != "start_time")
                .collect()
        };
        let (mut source, _) = stream_source(
            StreamScript {
                replies: vec![
                    Ok(vec![mi_metadata("2020-01-01T06:09:59Z")]),
                    Ok(layout),
                    Ok(vec![mi_metadata("2020-01-01T06:10:01Z")]),
                ],
                generation: Some(1),
                ..Default::default()
            },
            &request(),
        );
        let description = source.describe().await.unwrap();
        assert_eq!(history(&description).coverage.state, SourceState::Unavailable);
        assert_eq!(
            history(&description).coverage.error_code,
            Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
        );
        assert!(history(&description).current_reader.is_none());
        assert!(drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 3, "no denied/unsupported history or epoch query");
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn boxed_instances_do_not_dispatch_managed_instance_layout_or_history_sql() {
    let before = replace(&mi_metadata("2020-01-01T06:09:59Z"), &[("edition", Val::Int(3))]);
    let after = replace(&mi_metadata("2020-01-01T06:10:01Z"), &[("edition", Val::Int(3))]);
    let (mut source, _) = stream_source(
        StreamScript { replies: vec![Ok(vec![before]), Ok(vec![after])], generation: Some(1), ..Default::default() },
        &request(),
    );
    let description = source.describe().await.unwrap();
    assert_eq!(history(&description).coverage.error_code, Some(ErrorCode::Unsupported));
    assert_eq!(history(&description).native_engine_edition, 3);
    assert!(drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 2);
    let _ = source.close().await;
}

#[tokio::test]
async fn final_member_process_epoch_clock_and_connection_changes_withdraw_the_original_capture() {
    for label in ["member", "process", "epoch", "clock", "connection"] {
        let mut plan = script(vec![first()]);
        match label {
            "member" => {
                plan.replies[3] = Ok(vec![replace(
                    &mi_metadata("2020-01-01T06:10:01Z"),
                    &[("server_name", Val::Text("other".into()))],
                )])
            }
            "process" => {
                plan.replies[3] =
                    Ok(vec![replace(&mi_metadata("2020-01-01T06:10:01Z"), &[("process_id", Val::Int(43))])])
            }
            "epoch" => plan.replies[4] = Ok(vec![instance_epoch(101)]),
            "clock" => plan.replies[3] = Ok(vec![mi_metadata("2020-01-01T06:09:59Z")]),
            "connection" => plan.change_generation_at = Some(5),
            _ => {}
        }
        let (mut source, _) = stream_source(plan, &request());
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed, "{label}");
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn unknown_or_changed_original_connection_and_cancelled_description_cannot_authorize_followup_sql() {
    for label in ["unknown", "changed-layout", "changed-epoch", "changed"] {
        let mut plan = script(vec![first()]);
        if label == "unknown" {
            plan.generation = None;
        }
        plan.change_generation_at = match label {
            "changed-layout" => Some(2),
            "changed-epoch" => Some(3),
            "changed" => Some(4),
            _ => None,
        };
        let (mut source, _) = stream_source(plan, &request());
        assert!(source.describe().await.is_err(), "{label}");
        let queries = source.query_count();
        assert_eq!(
            queries,
            match label {
                "unknown" => 1,
                "changed-layout" => 2,
                "changed-epoch" => 3,
                _ => 4,
            },
            "{label}"
        );
        assert!(source.describe().await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), queries);
        let _ = source.close().await;
    }
    let (mut source, trace) = stream_source(
        StreamScript { generation: Some(1), unconfirmed_shutdown: true, ..Default::default() },
        &request(),
    );
    trace.pause_on_query(1);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.describe()).await.is_err());
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(trace.close_count(), 1);
}

#[test]
fn three_hour_managed_instance_window_is_rejected_by_installed_route() {
    let mut request = request();
    request.selection = CollectionSelection::ResourceHistory {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T09:00:00Z".into(),
    };
    let (driver, _) = StreamScript::default().provider("fixture.invalid", 1433).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).is_err());
}

#[tokio::test]
async fn two_hour_native_history_spans_delivery_pages_with_one_paid_native_query() {
    let start = chrono::DateTime::parse_from_rfc3339("2020-01-01T06:00:00Z").unwrap();
    let rows: Vec<_> = (0..480)
        .map(|index| {
            let end = start + chrono::Duration::seconds(index * 15);
            replace(
                &frame(&(end - chrono::Duration::seconds(15)).to_rfc3339(), &end.to_rfc3339()),
                &[("observed_at", Val::Text("2020-01-01T08:10:00Z".into()))],
            )
        })
        .collect();
    let mut plan = script(rows);
    plan.replies[0] = Ok(vec![mi_metadata("2020-01-01T08:09:59Z")]);
    plan.replies[3] = Ok(vec![mi_metadata("2020-01-01T08:10:01Z")]);
    let mut request = request();
    request.selection = CollectionSelection::ResourceHistory {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T08:00:00Z".into(),
    };
    let (mut source, _) = stream_source(plan, &request);
    let description = source.describe().await.unwrap();
    assert_eq!(history(&description).coverage.records, 480);
    assert_eq!(history(&description).native_rows, 480);
    assert_eq!(source.query_count(), 4);
    let records = drain_stream(source.as_mut(), TelemetryStream::ResourceSamples).await;
    assert_eq!(records.len(), 480);
    assert_eq!(source.query_count(), 4, "all native batches belong to one selected query, not repeated reads");
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancellation_with_a_started_stream_retires_the_same_owner_before_any_final_query() {
    let mut plan = script(vec![first()]);
    plan.pause_batches = true;
    plan.unconfirmed_shutdown = true;
    let (mut source, trace) = stream_source(plan, &request());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.describe()).await.is_err());
    assert_eq!(source.query_count(), 4);
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(trace.close_count(), 1);
}
