//! Composed SQL Server performance-counter routes through the installed `MssqlBinding`.

use super::MssqlBinding;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::{Observation, ObservationBody, telemetry::*};
use culprit_model::{
    CaptureIdentity,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit},
    runtime_measurement::MeasurementValue,
};
use culprit_model::{
    MeasurementScope,
    error::{Error, ErrorCode},
    time::ResetMarker,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, instance_epoch, instance_metadata, replace,
};
use culprit_mssql_provider::sources;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use std::collections::BTreeMap;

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

fn clock(at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(0))])
}

fn instance_counter_row(at: &str) -> NativeRow {
    let mut values = BTreeMap::from([
        ("counter_observed_at".to_owned(), Val::Text(at.into())),
        ("engine_edition".to_owned(), Val::Int(3)),
        ("database_edition".to_owned(), Val::Null),
        ("replica_id".to_owned(), Val::Null),
        ("native_object".to_owned(), Val::Text("SQLServer:SQL Statistics".into())),
        ("native_name".to_owned(), Val::Text("Batch Requests/sec".into())),
        ("native_instance".to_owned(), Val::Text("".into())),
        ("native_type".to_owned(), Val::Int(272_696_576)),
        ("value".to_owned(), Val::Int(9_007_199_254_740_993)),
        ("rg_group_id".to_owned(), Val::Null),
        ("rg_pool_id".to_owned(), Val::Null),
        ("rg_name".to_owned(), Val::Null),
        ("rg_statistics_started_without_offset".to_owned(), Val::Null),
    ]);
    for row in [instance_metadata(), instance_epoch(100)] {
        values.extend(row.columns().map(|(key, value)| (key.to_owned(), value.clone())));
    }
    values.insert("observed_at".into(), Val::Text(at.into()));
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

async fn capture_instance_counters(rows: Vec<NativeRow>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let unsupported =
        || Err(ScriptError::Source(Error::new(ErrorCode::Unsupported, "other operational families unavailable")));
    let replies = vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock("2020-01-01T06:02:00Z")]),
        unsupported(),
        unsupported(),
        unsupported(),
        unsupported(),
        unsupported(),
        unsupported(),
        Ok(rows),
        unsupported(),
        unsupported(),
        Ok(vec![clock("2020-01-01T06:02:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
    ];
    let request = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("operational performance counter page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    (description, records)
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
async fn shared_performance_counters_preserve_meaning_precision_and_distinct_keys_through_binding() {
    let base = instance_counter_row("2020-01-01T06:02:00.5Z");
    let gauge = replace(
        &base,
        &[
            ("native_object", Val::Text("SQLServer:Buffer Manager".into())),
            ("native_name", Val::Text("Page life expectancy".into())),
            ("native_type", Val::Int(65_792)),
        ],
    );
    let (description, records) = capture_instance_counters(vec![base.clone(), gauge]).await;
    assert_eq!(records.len(), 1);
    let exported = export_roundtrip(&description, "perf-meaning-and-precision", records[0].clone());
    let TelemetryRecord::Operational(Observation { source, body: ObservationBody::CounterSet(set), .. }) =
        &exported.record
    else {
        panic!("bound performance counter set")
    };
    assert_eq!(source, sources::PERFORMANCE_COUNTERS.name);
    assert!(exported.record.is_valid());
    assert_eq!(set.counters.len(), 2);
    assert_eq!(set.counters[0].value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(set.counters[0].nature, CounterNature::Cumulative);
    assert_eq!(set.counters[1].nature, CounterNature::Gauge);
    assert_eq!(set.counters[1].unit, CounterUnit::Seconds);
    assert!(set.counters.iter().all(|row| row.reset == ResetMarker::Unknown && row.scope == MeasurementScope::Server));
    assert_ne!(set.counters[0].key, set.counters[1].key);

    let instanced = replace(
        &base,
        &[
            ("native_object", Val::Text("SQLServer:Plan Cache".into())),
            ("native_name", Val::Text("Cache Pages".into())),
            ("native_instance", Val::Text("SQL Plans".into())),
            ("native_type", Val::Int(65_792)),
        ],
    );
    let (description, records) = capture_instance_counters(vec![base, instanced]).await;
    assert_eq!(records.len(), 1);
    let exported = export_roundtrip(&description, "perf-instanced-counters", records[0].clone());
    let TelemetryRecord::Operational(Observation { body: ObservationBody::CounterSet(set), .. }) = &exported.record
    else {
        panic!("bound performance counter set")
    };
    assert_eq!(set.counters.len(), 2);
    assert_ne!(set.counters[0].key, set.counters[1].key);
}
