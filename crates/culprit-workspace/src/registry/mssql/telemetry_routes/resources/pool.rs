use super::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SampleHistoryHeader, SourceShutdown, TelemetryStream,
};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
                native: NativeIdentity::new("fixture-pool"),
            },
        },
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

fn edition() -> std::result::Result<Vec<NativeRow>, ScriptError> {
    Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])])
}

fn pool_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(at.into())),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Null),
        ("avg_log_write_percent", Val::Float(70.0)),
        ("max_worker_percent", Val::Float(35.0)),
        ("max_session_percent", Val::Float(40.0)),
        ("avg_instance_memory_percent", Val::Float(65.0)),
        ("avg_instance_cpu_percent", Val::Float(80.0)),
        ("avg_edtu_percent", Val::Float(0.0)),
        ("instance_vcores", Val::Float(8.0)),
        ("used_storage_mb", Val::Int(512)),
        ("allocated_storage_mb", Val::Int(768)),
        ("storage_limit_mb", Val::Int(1024)),
        ("used_storage_percent", Val::Float(50.0)),
        ("allocated_storage_percent", Val::Float(75.0)),
    ])
}

#[tokio::test]
async fn explicit_pool_capture_uses_the_common_lifecycle_without_a_synthetic_database_or_replica() {
    let (mut source, trace) = source(
        vec![
            edition(),
            Ok(vec![pool_member()]),
            Ok(vec![inventory_row()]),
            Ok(vec![pool_member()]),
            Ok(vec![pool_row("2020-01-01T06:00:15Z"), pool_row("2020-01-01T06:00:30Z")]),
            Ok(vec![pool_member()]),
            Ok(vec![inventory_row()]),
        ],
        &request(),
        None,
    );
    let description = source.describe().await.unwrap();
    assert!(matches!(description.target, CollectionTarget::Shared(_)));
    assert_eq!(description.source, culprit_core::source_id::POOL_RESOURCES);
    let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } =
        &description.observation
    else {
        panic!("expected pool retained history")
    };
    assert_eq!(history.nominal_period_ms, None);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected sample page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 2);
    for record in records {
        let exported = export_roundtrip(&description, "pool-capture", record);
        let TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(sample)) = exported.record else {
            panic!("expected portable resource sample")
        };
        assert!(sample.replica_id.is_none());
        assert!(sample.is_valid());
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 7);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn a_wrong_pool_or_namespace_stops_before_history_is_read() {
    for (column, value) in [("pool_name", "another-pool"), ("server_name", "another-server")] {
        let (mut source, _) = source(
            vec![edition(), Ok(vec![replace(&pool_member(), &[(column, Val::Text(value.into()))])])],
            &request(),
            None,
        );
        let error = source.describe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 2);
        assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
        assert_eq!(source.query_count(), 2);
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn membership_moves_are_rechecked_before_each_page_and_recreated_member_storage_prevents_publication() {
    let moved = replace(&pool_member(), &[("pool_name", Val::Text("another-pool".into()))]);
    let (mut source, trace) =
        source(vec![edition(), Ok(vec![pool_member()]), Ok(vec![inventory_row()]), Ok(vec![moved])], &request(), None);
    source.describe().await.unwrap();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert!(!trace.calls().iter().any(|call| call.sql.contains("SELECT TOP (@P1)")));

    let changed = replace(&pool_member(), &[("physical_incarnation", Val::Text("replacement-storage".into()))]);
    let (mut source, _) = super::source(
        vec![
            edition(),
            Ok(vec![pool_member()]),
            Ok(vec![inventory_row()]),
            Ok(vec![pool_member()]),
            Ok(vec![pool_row("2020-01-01T06:00:15Z"), pool_row("2020-01-01T06:00:30Z")]),
            Ok(vec![changed]),
        ],
        &request(),
        None,
    );
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn native_head_lag_waits_for_the_exact_window_without_reading_sample_payloads() {
    let lagging = replace(&inventory_row(), &[("available_until", Val::Text("2020-01-01T06:00:30Z".into()))]);
    let (mut source, _) = source(vec![edition(), Ok(vec![pool_member()]), Ok(vec![lagging])], &request(), None);
    source.describe().await.unwrap();
    assert!(matches!(
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap(),
        CollectionRead::Stopped(CollectionStop::SourceNotReady)
    ));
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
