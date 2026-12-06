//! Composed SQL Server wait-counter routes through the installed `MssqlBinding`.
use super::MssqlBinding;
use culprit_core::{
    Error, ErrorCode, MeasurementScope, ResetMarker, SourceState, TelemetryProvider, engine_ids, telemetry::*,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, instance_epoch, instance_metadata, replace,
};

fn instance_subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    }
}

fn wait_row(wait: &str, tasks: i64, ms: i64, signal_ms: i64) -> NativeRow {
    NativeRow::of(&[
        ("wait_type", Val::Text(wait.into())),
        ("waiting_tasks_count", Val::Int(tasks)),
        ("wait_time_ms", Val::Int(ms)),
        ("signal_wait_time_ms", Val::Int(signal_ms)),
        ("max_wait_time_ms", Val::Int(7)),
    ])
}

fn clock(at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(0))])
}

fn replies(
    waits: std::result::Result<Vec<NativeRow>, ScriptError>,
) -> Vec<std::result::Result<Vec<NativeRow>, ScriptError>> {
    vec![
        Ok(vec![replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))])]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock("2020-01-01T06:00:00Z")]),
        waits,
        Ok(vec![clock("2020-01-01T06:00:01Z")]),
        Ok(vec![replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
        Ok(vec![instance_epoch(100)]),
    ]
}

fn wait_request() -> CollectionRequest {
    CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)),
        budget: CollectionBudget::default(),
    }
}

fn export_roundtrip(description: &CollectionDescription, id: &str, record: TelemetryRecord) -> ExportedRecord {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: id.into(), revision: None };
    let exported = ExportedRecord::new_in(description, &capture, record, owner).unwrap();
    let wire = serde_json::to_vec(&exported).unwrap();
    assert_eq!(serde_json::from_slice::<ExportedRecord>(&wire).unwrap(), exported);
    exported
}

#[tokio::test]
async fn bound_wait_counters_preserve_exact_integers_inconsistent_totals_and_truthful_source_states() {
    let request = wait_request();
    let (provider, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        replies(Ok(vec![
            wait_row("WRITELOG", 9_007_199_254_740_993, 9_007_199_254_740_993, 2),
            wait_row("LOGBUFFER", 3, 3, 2),
            wait_row("SLEEP_TASK", 3, 2, 2),
            wait_row("BACKGROUND_NATIVE_WAIT", 3, 1, 2),
        ])),
    )
    .unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(&request).unwrap();
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.sources[0].records, 4);
    assert_eq!(snapshot.sources[0].state, SourceState::Collected);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::WaitCounterSamples, None).await.unwrap()
    else {
        panic!("wait counter page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 4);
    let mut rows = Vec::new();
    for (index, record) in records.into_iter().enumerate() {
        let exported = export_roundtrip(&description, &format!("wait-{index}"), record);
        let TelemetryRecord::WaitCounter(wait) = exported.record else { panic!("wait counter record") };
        assert!(wait.is_valid_for(engine_ids::MSSQL));
        assert_eq!(wait.reset, ResetMarker::Unknown);
        assert_eq!(wait.scope, MeasurementScope::Server);
        rows.push(wait);
    }
    assert_eq!(rows[0].wait_type, "WRITELOG");
    assert_eq!(rows[0].wait_time_ms, "9007199254740993");
    assert_eq!(rows[0].waiting_tasks_count, "9007199254740993");
    assert!(rows.iter().any(|row| row.wait_type == "LOGBUFFER"));
    assert_eq!(rows[3].wait_type, "BACKGROUND_NATIVE_WAIT");
    assert_eq!(rows[3].wait_time_ms, "1");
    assert_eq!(rows[3].signal_wait_time_ms, "2");
    assert_eq!(rows[3].resource_wait_time_ms(), None);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let denied = Error::new(ErrorCode::PermissionDenied, "fixture denied");
    for (input, expected) in
        [(Ok(vec![]), SourceState::Empty), (Err(ScriptError::Source(denied)), SourceState::Unavailable)]
    {
        let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies(input)).unwrap();
        let mut source = MssqlBinding(provider).telemetry_source(&request).unwrap();
        let description = source.describe().await.unwrap();
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.sources[0].state, expected);
        assert_eq!(snapshot.sources[0].records, 0);
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::WaitCounterSamples, None).await.unwrap()
        else {
            panic!("empty wait counter page")
        };
        assert!(records.is_empty());
        assert!(next_cursor.is_none());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}
