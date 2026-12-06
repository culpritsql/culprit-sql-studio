//! Composed SQL Server tempdb and persistent version-store routes through the installed `MssqlBinding`.
use super::MssqlBinding;
use culprit_core::{
    Error, ErrorCode, MeasurementScope, Observation, ObservationBody, TelemetryProvider,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, database_context, instance_epoch, instance_metadata, replace,
};
use culprit_mssql_provider::sources;

fn pvs_layout() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Int(16)),
        ("native_view", Val::Int(1)),
        ("adr_column", Val::Int(1)),
    ])
}

fn pvs_row() -> NativeRow {
    NativeRow::of(&[
        ("pvs_filegroup_id", Val::Int(1)),
        ("persistent_version_store_size_kb", Val::Int(9_007_199_254_740_993)),
        ("online_index_version_store_size_kb", Val::Null),
        ("current_aborted_transaction_count", Val::Int(0)),
        ("oldest_active_transaction_id", Val::Int(9_007_199_254_740_993)),
        ("min_transaction_timestamp", Val::Int(-1)),
        ("offrow_version_cleaner_start_time", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("offrow_version_cleaner_end_time", Val::Null),
    ])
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
async fn cleanup_route_binds_tempdb_and_persistent_version_store_observations_through_binding() {
    let authority = database_context(3);
    let replies = vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority.clone()]),
        Err(ScriptError::Source(Error::new(ErrorCode::Unsupported, "horizon unavailable"))),
        Ok(vec![NativeRow::of(&[
            ("native_rows", Val::Int(1)),
            ("known_rows", Val::Int(1)),
            ("reserved_space_kb", Val::Int(9_007_199_254_740_993)),
        ])]),
        Ok(vec![pvs_layout()]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(1))])]),
        Ok(vec![pvs_row()]),
        Ok(vec![NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:01Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![replace(&authority, &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ];
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
        budget: CollectionBudget::default(),
    };
    let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(&request).unwrap();
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("cleanup operational page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 2);

    let tempdb = export_roundtrip(&description, "version-store-tempdb", records[0].clone());
    let TelemetryRecord::Operational(Observation {
        source: tempdb_source,
        body: ObservationBody::CounterSample(sample),
        ..
    }) = &tempdb.record
    else {
        panic!("bound tempdb version store observation")
    };
    assert!(tempdb.record.is_valid());
    assert_eq!(tempdb_source, sources::VERSION_STORE.name);
    assert_eq!(sample.value, MeasurementValue::Integer("9007199254740993".into()));
    assert_eq!(sample.unit, CounterUnit::Kibibytes);
    assert_eq!(sample.nature, CounterNature::Gauge);
    assert_eq!(sample.scope, MeasurementScope::Database);

    let persistent = export_roundtrip(&description, "version-store-pvs", records[1].clone());
    let TelemetryRecord::Operational(Observation {
        source: pvs_source,
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlPersistentVersionStore(pvs))),
        ..
    }) = &persistent.record
    else {
        panic!("bound persistent version store observation")
    };
    assert!(persistent.record.is_valid());
    assert_eq!(pvs_source, sources::PERSISTENT_VERSION_STORE.name);
    assert_eq!(pvs.off_row_kibibytes.as_deref(), Some("9007199254740993"));
    assert_eq!(pvs.minimum_transaction_timestamp.as_deref(), Some("-1"));
    assert_eq!(pvs.off_row_cleanup.started_without_offset.as_deref(), Some("2020-01-01T07:58:30.1533333"));

    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 12);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
