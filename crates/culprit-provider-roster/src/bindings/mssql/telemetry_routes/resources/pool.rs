use super::*;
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

pub(in super::super) fn replies() -> Replies {
    vec![
        edition(),
        Ok(vec![pool_member()]),
        Ok(vec![inventory_row()]),
        Ok(vec![pool_member()]),
        Ok(vec![pool_row("2020-01-01T06:00:15Z"), pool_row("2020-01-01T06:00:30Z")]),
        Ok(vec![pool_member()]),
        Ok(vec![inventory_row()]),
    ]
}

#[tokio::test]
async fn explicit_pool_capture_uses_the_common_lifecycle_without_a_synthetic_database_or_replica() {
    let (mut source, trace) = source(replies(), &request(), Some(1));
    let description = source.describe().await.unwrap();
    assert!(matches!(description.target, CollectionTarget::Shared(_)));
    assert_eq!(description.source, culprit_mssql::read_sources::resources::POOL_RESOURCES.id);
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
